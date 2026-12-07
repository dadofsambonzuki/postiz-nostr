process.env.JWT_SECRET = process.env.JWT_SECRET || 'nostr-provider-spec-secret';

const TEST_PRIVATE_KEY = '7f'.repeat(32);
const RELAYS = [
  'wss://nos.lol',
  'wss://relay.damus.io',
  'wss://relay.snort.social',
  'wss://temp.iris.to',
  'wss://vault.iris.to',
];

type SignedEvent = {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
};

// The provider talks to the network through the module-level SimplePool and
// Relay.connect. Both are swapped here; finalizeEvent/getPublicKey/verifyEvent
// stay real so the tests sign and verify actual events.
const state = {
  published: [] as { url: string; event: SignedEvent }[],
  connected: [] as string[],
  downRelays: new Set<string>(),
  silentRelays: new Set<string>(),
  closingRelays: new Set<string>(),
  rejectedRelays: new Map<string, string>(),
  profileEvent: null as null | { kind: number; content: string },
  poolQueries: [] as { relays: string[]; filter: any }[],
};

const mockPoolGet = async (relays: string[], filter: any) => {
  state.poolQueries.push({ relays, filter });
  return state.profileEvent;
};

const mockRelayConnect = async (url: string) => {
  state.connected.push(url);
  if (state.downRelays.has(url)) {
    throw new Error(`relay refused: ${url}`);
  }

  let handlers: any = null;
  return {
    subscribe(_filters: any, opts: any) {
      handlers = opts;
      return { close: () => undefined };
    },
    async publish(event: SignedEvent) {
      state.published.push({ url, event });
      if (state.downRelays.has(url) || state.closingRelays.has(url)) {
        // The relay drops the connection before answering.
        handlers?.onclose?.();
        throw new Error(`connection closed: ${url}`);
      }
      if (state.silentRelays.has(url)) {
        // Accepts the event and never answers: only the provider's timeout ends it.
        return new Promise<string>(() => undefined);
      }
      const rejected = state.rejectedRelays.get(url);
      if (rejected) {
        return rejected;
      }
      // nostr-tools resolves with '' when the relay accepted the event.
      return '';
    },
    close: () => undefined,
  };
};

jest.mock('nostr-tools', () => {
  const actual = jest.requireActual('nostr-tools');
  return {
    ...actual,
    SimplePool: jest.fn().mockImplementation(() => ({
      get: (...args: any[]) => mockPoolGet(...(args as [string[], any])),
    })),
    Relay: { connect: (url: string) => mockRelayConnect(url) },
  };
});

import { getPublicKey, nip19, verifyEvent } from 'nostr-tools';
import { NostrProvider } from '@gitroom/nestjs-libraries/integrations/social/nostr.provider';
import { AuthService } from '@gitroom/helpers/auth/auth.service';
import type { PostDetails } from '@gitroom/nestjs-libraries/integrations/social/social.integrations.interface';

const keyBytes = () => Uint8Array.from(Buffer.from(TEST_PRIVATE_KEY, 'hex'));
const pubkey = () => getPublicKey(keyBytes());
const accessToken = () => AuthService.signJWT({ password: TEST_PRIVATE_KEY });
const authCode = (payload: unknown) =>
  Buffer.from(JSON.stringify(payload)).toString('base64');

const postDetails = (over: Partial<PostDetails> = {}): PostDetails => ({
  id: 'post-db-1',
  message: 'gm',
  settings: {},
  ...over,
});

describe('NostrProvider', () => {
  let provider: NostrProvider;

  beforeEach(() => {
    provider = new NostrProvider();
    state.published = [];
    state.connected = [];
    state.downRelays.clear();
    state.silentRelays.clear();
    state.closingRelays.clear();
    state.rejectedRelays.clear();
    state.profileEvent = null;
    state.poolQueries = [];
    // the relay size limit is checked against NIP-11 over the network: keep the
    // suite offline by answering "no advertised limit"
    (provider as any).relayMessageLimit = async () => undefined;
  });

  describe('channel contract', () => {
    it('exposes the nostr identifier and editor settings', () => {
      expect(provider.identifier).toBe('nostr');
      expect(provider.name).toBe('Nostr');
      expect(provider.editor).toBe('normal');
      expect(provider.scopes).toEqual([]);
      // NIP-11: the strictest of the default relays advertises a 131072 byte
      // message, and 30000 characters always fit inside it
      expect(provider.maxLength()).toBe(30000);
    });

    it('asks for an nsec or hex private key as a password field', async () => {
      const [field, ...rest] = await provider.customFields();

      expect(rest).toEqual([]);
      expect(field.key).toBe('password');
      expect(field.type).toBe('password');
      expect(field.label).toMatch(/nsec1… or 64-character hex/);

      // The UI splits the string on '/' and compiles the inner pattern.
      const pattern = field.validation.slice(1, field.validation.lastIndexOf('/'));
      const test = (value: string) => new RegExp(pattern).test(value);
      expect(test(TEST_PRIVATE_KEY)).toBe(true);
      expect(test(nip19.nsecEncode(keyBytes()))).toBe(true);
      expect(test('not-a-key')).toBe(false);
      expect(test('ab'.repeat(20))).toBe(false);
    });

    it('has no OAuth refresh or authorisation URL of its own', async () => {
      // The channel is key-based: the connect form posts a custom field, so
      // refreshToken stays empty rather than calling a platform endpoint.
      await expect(provider.refreshToken('irrelevant')).resolves.toEqual({
        refreshToken: '',
        expiresIn: 0,
        accessToken: '',
        id: '',
        name: '',
        picture: '',
        username: '',
      });

      const authUrl = await provider.generateAuthUrl();
      expect(authUrl.state).toBe(authUrl.url);
      expect(authUrl.codeVerifier).toHaveLength(10);
      expect(authUrl.url).toHaveLength(17);
    });
  });

  describe('authenticate', () => {
    it('derives the pubkey from the hex key and queries relays for the profile', async () => {
      state.profileEvent = {
        kind: 0,
        content: JSON.stringify({
          name: 'nathan',
          display_name: 'Nathan Day',
          picture: 'https://cdn.example/p.png',
        }),
      };

      const result = await provider.authenticate({
        code: authCode({ password: TEST_PRIVATE_KEY }),
        codeVerifier: 'verifier',
      });

      expect(result).toMatchObject({
        id: pubkey(),
        name: 'Nathan Day',
        username: nip19.npubEncode(pubkey()),
        picture: 'https://cdn.example/p.png',
        refreshToken: '',
      });

      // the channel keeps a per-channel relay list from the connect form
      expect(result.additionalSettings).toEqual([
        expect.objectContaining({ title: 'Relays', type: 'textarea' }),
      ]);

      expect(state.poolQueries).toEqual([
        {
          relays: RELAYS,
          filter: { kinds: [0], authors: [pubkey()], limit: 1 },
        },
      ]);
    });

    it('wraps only the private key in the access token', async () => {
      const result = await provider.authenticate({
        code: authCode({ password: TEST_PRIVATE_KEY }),
        codeVerifier: 'verifier',
      });

      const payload = AuthService.verifyJWT(result.accessToken) as any;
      expect(payload.password).toBe(TEST_PRIVATE_KEY);
      expect(result.expiresIn).toBeGreaterThan(199 * 365 * 24 * 60 * 60);
    });

    it('falls back through displayName and name fields', async () => {
      state.profileEvent = {
        kind: 0,
        content: JSON.stringify({
          displayName: 'Nathan',
          name: 'nathan',
        }),
      };

      const result = await provider.authenticate({
        code: authCode({ password: TEST_PRIVATE_KEY }),
        codeVerifier: 'verifier',
      });

      expect(result.name).toBe('Nathan');
      expect(result.username).toBe(nip19.npubEncode(pubkey()));
      expect(result.picture).toBe('');
    });

    it('uses placeholder details when the author has no metadata event', async () => {
      const result = await provider.authenticate({
        code: authCode({ password: TEST_PRIVATE_KEY }),
        codeVerifier: 'verifier',
      });

      expect(result.name).toBe('No Name');
      expect(result.username).toBe(nip19.npubEncode(pubkey()));
      expect(result.picture).toBe('');
    });

    it('ignores metadata that is not valid JSON', async () => {
      state.profileEvent = { kind: 0, content: 'not-json' };

      const result = await provider.authenticate({
        code: authCode({ password: TEST_PRIVATE_KEY }),
        codeVerifier: 'verifier',
      });

      expect(result.name).toBe('No Name');
      expect(result.username).toBe(nip19.npubEncode(pubkey()));
    });

    it('ignores metadata that carries no name', async () => {
      state.profileEvent = {
        kind: 0,
        content: JSON.stringify({ about: 'just a bio' }),
      };

      const result = await provider.authenticate({
        code: authCode({ password: TEST_PRIVATE_KEY }),
        codeVerifier: 'verifier',
      });

      expect(result.name).toBe('No Name');
      expect(result.username).toBe(nip19.npubEncode(pubkey()));
      expect(result.picture).toBe('');
    });

    it('accepts an nsec key and signs as the same account', async () => {
      const fromHex = await provider.authenticate({
        code: authCode({ password: TEST_PRIVATE_KEY }),
        codeVerifier: 'verifier',
      });
      const fromNsec = await provider.authenticate({
        code: authCode({ password: nip19.nsecEncode(keyBytes()) }),
        codeVerifier: 'verifier',
      });

      expect(fromNsec.id).toBe(fromHex.id);
      // the token stores the canonical hex key, so both channels sign alike
      expect(AuthService.verifyJWT(fromNsec.accessToken).password).toBe(
        TEST_PRIVATE_KEY
      );
    });

    it('rejects a code that is not a base64 JSON payload', async () => {
      const result = await provider.authenticate({
        code: Buffer.from('definitely not json').toString('base64'),
        codeVerifier: 'verifier',
      });

      expect(result).toMatch(/connection details/i);
    });

    it('rejects a payload with no private key', async () => {
      const result = await provider.authenticate({
        code: authCode({}),
        codeVerifier: 'verifier',
      });

      expect(result).toMatch(/private key/i);
    });

    it('rejects a key that is neither nsec nor 64-character hex', async () => {
      const result = await provider.authenticate({
        code: authCode({ password: 'not-a-key' }),
        codeVerifier: 'verifier',
      });

      expect(result).toMatch(/Unrecognised Nostr key/);
    });
  });

  describe('post', () => {
    it('publishes a signed kind 1 note authored by the channel key', async () => {
      const before = Math.floor(Date.now() / 1000);
      const [result] = await provider.post(pubkey(), accessToken(), [
        postDetails(),
      ]);

      expect(state.published).toHaveLength(RELAYS.length);
      expect(state.published.map((p) => p.url)).toEqual(RELAYS);

      const event = state.published[0].event;
      expect(event.kind).toBe(1);
      expect(event.pubkey).toBe(pubkey());
      expect(event.content).toBe('gm');
      expect(event.tags).toEqual([]);
      expect(verifyEvent(event)).toBe(true);
      expect(event.created_at).toBeGreaterThanOrEqual(before);
      expect(event.created_at).toBeLessThanOrEqual(before + 5);

      expect(result).toEqual({
        id: 'post-db-1',
        postId: event.id,
        releaseURL: `https://primal.net/e/${event.id}`,
        status: 'completed',
      });
    });

    it('appends media URLs below the message', async () => {
      await provider.post(pubkey(), accessToken(), [
        postDetails({
          message: 'two pics',
          media: [
            { type: 'image', path: 'https://cdn.example/a.png', alt: 'a' },
            { type: 'image', path: 'https://cdn.example/b.png' },
          ],
        }),
      ]);

      expect(state.published[0].event.content).toBe(
        'two pics\n\nhttps://cdn.example/a.png\n\nhttps://cdn.example/b.png'
      );
    });

    it('publishes only the first post of a batch', async () => {
      await provider.post(pubkey(), accessToken(), [
        postDetails({ id: 'first', message: 'one' }),
        postDetails({ id: 'second', message: 'two' }),
      ]);

      expect(state.published.map((p) => p.event.content)).toEqual(
        RELAYS.map(() => 'one')
      );
    });

    it('keeps publishing when a relay refuses the connection', async () => {
      state.downRelays.add('wss://nos.lol');

      const [result] = await provider.post(pubkey(), accessToken(), [
        postDetails(),
      ]);

      expect(state.published.map((p) => p.url)).toEqual(
        RELAYS.filter((url) => url !== 'wss://nos.lol')
      );
      expect(result.postId).toBe(state.published[0].event.id);
      expect(result.status).toBe('completed');
    });

    it('publishes when a relay rejects the event', async () => {
      state.rejectedRelays.set('wss://nos.lol', 'blocked: not allowed to publish');

      const [result] = await provider.post(pubkey(), accessToken(), [
        postDetails(),
      ]);

      // Every relay still received it, and the id is the event that was sent.
      expect(state.published).toHaveLength(RELAYS.length);
      expect(result.postId).toBe(state.published[0].event.id);
    });

    it('throws, naming the relays, when no relay accepts the event', async () => {
      for (const url of RELAYS) {
        state.rejectedRelays.set(url, 'blocked: not allowed to publish');
      }

      await expect(
        provider.post(pubkey(), accessToken(), [postDetails()])
      ).rejects.toThrow(/no relay accepted .*blocked: not allowed to publish/);
    });

    it('does not wait for a relay that never answers', async () => {
      jest.useFakeTimers();
      try {
        state.silentRelays.add('wss://nos.lol');

        const pending = provider.post(pubkey(), accessToken(), [
          postDetails(),
        ]);
        await jest.advanceTimersByTimeAsync(10_001);

        const [result] = await pending;
        expect(result.postId).toMatch(/^[0-9a-f]{64}$/);
        expect(result.postId).toBe(state.published[0].event.id);
      } finally {
        jest.useRealTimers();
      }
    });
  });

  describe('comment', () => {
    it('replies to the parent event and tags its author', async () => {
      const [result] = await provider.comment(
        pubkey(),
        'parent-event-id',
        undefined,
        accessToken(),
        [postDetails({ message: 'a reply' })],
        {} as any
      );

      const event = state.published[0].event;
      expect(event.kind).toBe(1);
      expect(event.content).toBe('a reply');
      expect(event.tags).toEqual([
        ['e', 'parent-event-id', '', 'reply'],
        ['p', pubkey()],
      ]);
      expect(verifyEvent(event)).toBe(true);
      expect(result).toEqual({
        id: 'post-db-1',
        postId: event.id,
        releaseURL: `https://primal.net/e/${event.id}`,
        status: 'completed',
      });
    });

    it('threads onto the last reply when one is given', async () => {
      await provider.comment(
        pubkey(),
        'root-event-id',
        'last-reply-id',
        accessToken(),
        [postDetails({ message: 'third in the thread' })],
        {} as any
      );

      expect(state.published[0].event.tags).toEqual([
        ['e', 'last-reply-id', '', 'reply'],
        ['p', pubkey()],
      ]);
    });

    it('appends media URLs to replies as well', async () => {
      await provider.comment(
        pubkey(),
        'root-event-id',
        undefined,
        accessToken(),
        [
          postDetails({
            message: 'pic reply',
            media: [{ type: 'image', path: 'https://cdn.example/r.png' }],
          }),
        ],
        {} as any
      );

      expect(state.published[0].event.content).toBe(
        'pic reply\n\nhttps://cdn.example/r.png'
      );
    });
  });
});
