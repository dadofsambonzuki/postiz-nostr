import {
  AnalyticsData,
  AuthTokenDetails,
  MediaContent,
  PostDetails,
  PostResponse,
  SocialProvider,
} from '@gitroom/nestjs-libraries/integrations/social/social.integrations.interface';
import { makeSecureId } from '@gitroom/nestjs-libraries/services/make.secure.id';
import { createHash } from 'crypto';
import dayjs from 'dayjs';
import mime from 'mime';
import { SocialAbstract } from '@gitroom/nestjs-libraries/integrations/social.abstract';
import {
  getPublicKey,
  generateSecretKey,
  nip19,
  Relay,
  finalizeEvent,
  SimplePool,
  type Event,
  type EventTemplate,
} from 'nostr-tools';
import {
  BunkerSigner,
  parseBunkerInput,
  type BunkerPointer,
} from 'nostr-tools/nip46';

import WebSocket from 'ws';
import { AuthService } from '@gitroom/helpers/auth/auth.service';
import { Integration } from '@prisma/client';

// @ts-ignore
global.WebSocket = WebSocket;

const DEFAULT_RELAYS = [
  'wss://nos.lol',
  'wss://relay.damus.io',
  'wss://relay.snort.social',
  'wss://temp.iris.to',
  'wss://vault.iris.to',
];

const RELAYS_SETTING_TITLE = 'Relays';
const MAX_RELAYS = 20;

const pool = new SimplePool();

const PUBLISH_TIMEOUT = 10_000;

// Relay limits do not change often, and a scheduled run must not fetch NIP-11
// for every post.
const RELAY_LIMIT_TTL = 60 * 60 * 1000;

// The ["EVENT", …] wrapper plus the id, pubkey, signature and tags.
const EVENT_OVERHEAD = 1000;

// A channel is authorised either by a key Postiz holds, or by a NIP-46 bunker
// that signs for it; the access token carries whichever one this channel is.
type ChannelCredential =
  | { kind: 'key'; key: string }
  | {
      kind: 'bunker';
      pubkey: string;
      relays: string[];
      secret: string | null;
      localKey: string;
    };

type DecodedProfile =
  | { type: 'npub'; data: string }
  | { type: 'nprofile'; data: { pubkey: string } };

export class NostrProvider extends SocialAbstract implements SocialProvider {
  override maxConcurrentJob = 5;
  identifier = 'nostr';
  name = 'Nostr';
  isBetweenSteps = false;
  scopes = [] as string[];
  editor = 'normal' as const;
  toolTip =
    'Paste your Nostr private key as nsec1… or 64-character hex, or a bunker:// link to sign with a remote signer.'

  maxLength() {
    // NIP-11: relays advertise the limit for a whole websocket message, not
    // for the note. The strictest of the default public relays answers 131072
    // bytes (temp/vault.iris.to; snort 524288, damus 1000000), and 30000
    // characters always fit inside that even when every character is a 4-byte
    // code point. assertContentFits() checks the real limit of the relays the
    // channel actually publishes to before anything is signed.
    return 30000;
  }

  async customFields() {
    return [
      {
        key: 'password',
        label: 'Nostr private key (nsec1… or 64-character hex) or bunker:// link',
        hint: 'An nsec1… key, its 64-character hex form, or a bunker:// link to sign with a remote signer — stored encrypted with this channel',
        validation: `/^\\s*(nsec1[02-9ac-hj-np-z]{58}|[0-9a-fA-F]{64}|bunker:[^\\s]+)\\s*$/`,
        type: 'password' as const,
      },
    ];
  }

  // NIP-27: the composer inserts `nostr:<bech32>` for a picked mention.
  mentionFormat(idOrHandle: string, name: string) {
    const value = (idOrHandle || '').trim();
    if (/^[0-9a-f]{64}$/i.test(value)) {
      return `nostr:${nip19.npubEncode(value.toLowerCase())}`;
    }

    if (/^n(?:pub|profile)1[02-9ac-hj-np-z]+$/i.test(value)) {
      return `nostr:${value.toLowerCase()}`;
    }

    return value;
  }

  override async mention(
    token: string,
    data: { query: string },
    id: string,
    integration: Integration
  ) {
    const query = (data?.query || '').trim().replace(/^@/, '');
    if (!query || query.length > 128) {
      return { none: true as const };
    }

    // A pasted npub / nprofile: decode validates the checksum and the type.
    if (/^n(?:pub|profile)1[02-9ac-hj-np-z]+$/i.test(query)) {
      const bech32 = query.toLowerCase();
      try {
        const decoded = nip19.decode(bech32) as DecodedProfile;
        if (decoded.type !== 'npub' && decoded.type !== 'nprofile') {
          return { none: true as const };
        }

        return [
          {
            id: bech32,
            label: `${bech32.slice(0, 12)}…${bech32.slice(-6)}`,
            image: '',
          },
        ];
      } catch (err) {
        return { none: true as const };
      }
    }

    // NIP-05: name@domain, resolved from the domain's .well-known/nostr.json
    const nip05 = query.match(
      /^([a-z0-9._-]{1,64})@((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})$/i
    );
    if (!nip05) {
      return { none: true as const };
    }

    const [, name, domain] = nip05;
    try {
      const response = await this.fetch(
        `https://${domain.toLowerCase()}/.well-known/nostr.json?name=${encodeURIComponent(
          name
        )}`,
        {
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(8000),
        } as any,
        this.identifier
      );
      const document = await response.json();
      const pubkey = document?.names?.[name.toLowerCase()];
      if (!/^[0-9a-f]{64}$/i.test(pubkey || '')) {
        return { none: true as const };
      }

      return [
        {
          id: nip19.npubEncode(pubkey.toLowerCase()),
          label: `${name}@${domain.toLowerCase()}`,
          image: '',
        },
      ];
    } catch (err) {
      return { none: true as const };
    }
  }

  // NIP-27 `p` tags for every `nostr:npub1…` / `nostr:nprofile1…` in the text,
  // deduplicated by pubkey and in order of first appearance.
  private mentionTags(message: string): string[][] {
    const tags: string[][] = [];
    const seen = new Set<string>();

    for (const match of (message || '').matchAll(
      /nostr:(n(?:pub|profile)1[02-9ac-hj-np-z]{20,400})/gi
    )) {
      try {
        const decoded = nip19.decode(match[1].toLowerCase()) as DecodedProfile;
        const pubkey =
          decoded.type === 'npub'
            ? decoded.data
            : decoded.type === 'nprofile'
            ? decoded.data.pubkey
            : undefined;

        if (!pubkey || seen.has(pubkey)) {
          continue;
        }

        seen.add(pubkey);
        tags.push(['p', pubkey]);
      } catch (err) {
        // Not a valid entity - leave the text alone.
      }
    }

    return tags;
  }

  async refreshToken(refresh_token: string): Promise<AuthTokenDetails> {
    return {
      refreshToken: '',
      expiresIn: 0,
      accessToken: '',
      id: '',
      name: '',
      picture: '',
      username: '',
    };
  }

  async generateAuthUrl() {
    const state = makeSecureId(17);
    return {
      url: state,
      codeVerifier: makeSecureId(10),
      state,
    };
  }

  private normaliseSecretKey(password: string): { hex: string } | { error: string } {
    const value = (password || '').trim();

    if (!value) {
      return {
        error:
          'Paste your Nostr private key: an nsec1… key or its 64-character hex form.',
      };
    }

    if (value.toLowerCase().startsWith('nsec1')) {
      let decoded: ReturnType<typeof nip19.decode>;
      try {
        decoded = nip19.decode(value);
      } catch {
        return {
          error:
            'That nsec1… key is not valid bech32 (bad checksum or character). Copy it again from your signer.',
        };
      }

      if (decoded.type !== 'nsec') {
        return {
          error: `That is an ${decoded.type} key, not a private key. Paste the nsec1… private key.`,
        };
      }

      if (decoded.data.length !== 32) {
        return {
          error: `That nsec decodes to ${decoded.data.length} bytes, not 32. Paste a valid nsec1… key.`,
        };
      }

      return { hex: Buffer.from(decoded.data).toString('hex') };
    }

    if (/^[0-9a-fA-F]{64}$/.test(value)) {
      return { hex: value.toLowerCase() };
    }

    if (/^[0-9a-fA-F]+$/.test(value)) {
      return {
        error: `A hex Nostr private key must be exactly 64 characters (32 bytes); this one is ${value.length}.`,
      };
    }

    return {
      error:
        'Unrecognised Nostr key: paste an nsec1… key or a 64-character hex private key.',
    };
  }

  private secretKey(password: string) {
    const parsed = this.normaliseSecretKey(password);
    if ('error' in parsed) {
      throw new Error(parsed.error);
    }
    return Uint8Array.from(Buffer.from(parsed.hex, 'hex'));
  }

  // The token says how this channel is authorised: a key it holds, or a bunker
  // that signs for it. Channels connected before NIP-46 carried only a key.
  private credentialFromToken(accessToken: string): ChannelCredential {
    const payload = AuthService.verifyJWT(accessToken) as any;
    if (payload?.bunker?.localKey) {
      return { kind: 'bunker', ...payload.bunker };
    }

    return { kind: 'key', key: payload?.password };
  }

  private bunkerSigner(credential: {
    pubkey: string;
    relays: string[];
    secret: string | null;
    localKey: string;
  }) {
    return BunkerSigner.fromBunker(
      Uint8Array.from(Buffer.from(credential.localKey, 'hex')),
      {
        pubkey: credential.pubkey,
        relays: credential.relays,
        secret: credential.secret,
      },
      { pool }
    );
  }

  // One seam for both kinds of channel: a key signs here, a bunker is asked
  // over its relay (NIP-46) and the answer is the signed event.
  private async signEvent(
    template: EventTemplate,
    credential: ChannelCredential
  ): Promise<Event> {
    if (credential.kind === 'key') {
      return finalizeEvent(template, this.secretKey(credential.key));
    }

    const signer = this.bunkerSigner(credential);
    await signer.connect();
    try {
      return await signer.signEvent(template);
    } finally {
      await signer.close();
    }
  }

  private channelDetails(
    pubkey: string,
    user: any,
    tokenPayload: object
  ): AuthTokenDetails {
    return {
      id: pubkey,
      name: user.display_name || user.displayName || user.name || 'No Name',
      accessToken: AuthService.signJWT(tokenPayload),
      refreshToken: '',
      expiresIn: dayjs().add(200, 'year').unix() - dayjs().unix(),
      picture: user?.picture || '',
      username: nip19.npubEncode(pubkey),
      additionalSettings: [
        {
          title: RELAYS_SETTING_TITLE,
          description:
            'Comma or newline separated relays to publish this channel to (ws:// or wss://). Leave empty to use the server default.',
          type: 'textarea' as const,
          value: '',
        },
      ],
    };
  }

  // NIP-46: the signer holds the key, so connecting means asking it who it
  // signs as. The local key that talks to it is kept in the channel token so
  // the conversation can be resumed on every later publish.
  private async authenticateBunker(
    value: string
  ): Promise<AuthTokenDetails | string> {
    let pointer: BunkerPointer | null = null;
    try {
      pointer = await parseBunkerInput(value);
    } catch (err) {
      pointer = null;
    }

    if (!pointer) {
      return 'That bunker:// link is not valid. Paste the whole link from your signer, including its pubkey and relay.';
    }

    const localKey = Buffer.from(generateSecretKey()).toString('hex');

    let pubkey = '';
    try {
      const signer = this.bunkerSigner({
        pubkey: pointer.pubkey,
        relays: pointer.relays,
        secret: pointer.secret,
        localKey,
      });
      await signer.connect();
      try {
        pubkey = await signer.getPublicKey();
      } finally {
        await signer.close();
      }
    } catch (err: any) {
      // nostr-tools rejects this one with the signer's own error string
      const reason =
        typeof err === 'string'
          ? err
          : err?.message || 'no response from its relay';
      return `The remote signer refused the connection: ${reason}. Check that the signer is running, that the relay in the link is reachable, and that the link is the one the signer is showing.`;
    }

    if (!/^[0-9a-f]{64}$/i.test(pubkey || '')) {
      return 'The remote signer answered with something that is not a public key.';
    }

    let user: any = {};
    try {
      user = await this.findRelayInformation(pubkey, this.resolveRelays());
    } catch {
      user = {};
    }

    return this.channelDetails(pubkey, user, {
      bunker: {
        pubkey: pointer.pubkey,
        relays: pointer.relays,
        secret: pointer.secret,
        localKey,
      },
    });
  }

  // Comma or newline separated list -> ws:// and wss:// URLs only, trimmed,
  // deduplicated and capped. Invalid entries are dropped, never thrown.
  private parseRelays(value: string | undefined | null): string[] {
    const seen = new Set<string>();
    for (const entry of (value || '').split(/[\s,]+/)) {
      const relay = entry.trim();
      if (!/^wss?:\/\/\S+$/i.test(relay) || seen.has(relay)) {
        continue;
      }
      seen.add(relay);
      if (seen.size >= MAX_RELAYS) {
        break;
      }
    }
    return [...seen];
  }

  private relaySettingValue(integration?: Integration): string | undefined {
    const settings = integration?.additionalSettings;
    if (!settings) {
      return undefined;
    }

    let parsed: any;
    try {
      parsed = typeof settings === 'string' ? JSON.parse(settings) : settings;
    } catch {
      return undefined;
    }

    if (!Array.isArray(parsed)) {
      return undefined;
    }

    const entry = parsed.find((p: any) => p?.title === RELAYS_SETTING_TITLE);
    return typeof entry?.value === 'string' ? entry.value : undefined;
  }

  // Relay precedence: the channel's own list, then the install default in
  // NOSTR_RELAYS, then the built-in public relays. A level with no valid entry
  // falls through to the next one instead of failing the post.
  private resolveRelays(integration?: Integration): string[] {
    const perChannel = this.parseRelays(this.relaySettingValue(integration));
    if (perChannel.length) {
      return perChannel;
    }

    const installDefault = this.parseRelays(process.env.NOSTR_RELAYS);
    if (installDefault.length) {
      return installDefault;
    }

    return DEFAULT_RELAYS;
  }

  private async findRelayInformation(pubkey: string, relays: string[]) {
    // This queries ALL relays in parallel and resolves with
    // the first matching event from ANY relay.
    const evt = await pool.get(relays, {
      kinds: [0],
      authors: [pubkey],
      limit: 1,
    });

    if (!evt) return {};

    let content: any = {};
    try {
      content = JSON.parse(evt.content || '{}');
    } catch {
      return {};
    }

    if (content.name || content.displayName || content.display_name) {
      return content;
    }

    return {};
  }

  // A relay that connects and then never answers an EVENT must not hold a
  // scheduled post open until the activity times out.
  private async publishToRelay(relay: string, event: any) {
    const work = (async () => {
      const relayInstance = await Relay.connect(relay);
      try {
        // nostr-tools resolves with '' when the relay accepted the event,
        // otherwise with the reason it rejected it.
        return await relayInstance.publish(event);
      } finally {
        try {
          relayInstance.close();
        } catch (err) {
          /**empty**/
        }
      }
    })();

    let timer: NodeJS.Timeout;
    const timeout = new Promise<string>((resolve) => {
      timer = setTimeout(
        () => resolve('timeout waiting for the relay'),
        PUBLISH_TIMEOUT
      );
    });

    try {
      return { relay, reason: (await Promise.race([work, timeout])) || '' };
    } catch (err: any) {
      return { relay, reason: err?.message || String(err) };
    } finally {
      clearTimeout(timer!);
      // nobody awaits it once the race is over
      work.catch(() => undefined);
    }
  }

  private async publish(pubkey: string, event: any, relays: string[]) {
    const results = await Promise.all(
      relays.map((relay) => this.publishToRelay(relay, event))
    );

    if (!results.some((result) => !result.reason)) {
      throw new Error(
        `Nostr publish failed, no relay accepted event ${event.id}: ` +
          results
            .map((result) => `${result.relay} (${result.reason || 'unknown error'})`)
            .join(', ')
      );
    }

    return event.id;
  }

  async authenticate(params: {
    code: string;
    codeVerifier: string;
    refresh?: string;
  }) {
    let body: { password?: string };
    try {
      body = JSON.parse(Buffer.from(params.code, 'base64').toString());
    } catch {
      return 'Could not read the connection details. Close this window and try connecting again.';
    }

    const value = (body?.password || '').trim();

    if (/^bunker:/i.test(value)) {
      return this.authenticateBunker(value);
    }

    const parsed = this.normaliseSecretKey(value);
    if ('error' in parsed) {
      return parsed.error;
    }

    const pubkey = getPublicKey(this.secretKey(parsed.hex));

    let user: any = {};
    try {
      user = await this.findRelayInformation(pubkey, this.resolveRelays());
    } catch {
      user = {};
    }

    // Store the canonical hex form so keys connected before nsec support keep
    // working, and new nsec connections sign exactly the same way.
    return this.channelDetails(pubkey, user, { password: parsed.hex });
  }

  // NIP-23: the `d` tag is the article's identifier, and an event with the same
  // d replaces the previous one, so it has to stay the same across edits.
  private articleSlug(settings: any): string {
    const source = `${settings?.slug || settings?.title || ''}`
      .trim()
      .toLowerCase();
    const slug = source
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 80);

    return slug || makeSecureId(10).toLowerCase();
  }

  private articleTags(settings: any): string[][] {
    const tags: string[][] = [
      ['d', this.articleSlug(settings)],
      ['published_at', String(Math.floor(Date.now() / 1000))],
    ];

    if (settings?.title) {
      tags.push(['title', String(settings.title)]);
    }

    if (settings?.summary) {
      tags.push(['summary', String(settings.summary)]);
    }

    return tags;
  }

  private buildContent(post: PostDetails): string {
    const mediaContent = post.media?.map((m) => m.path).join('\n\n') || '';
    return mediaContent
      ? `${post.message}\n\n${mediaContent}`
      : post.message;
  }

  // BUD-02 servers the media is uploaded to before the note is signed. Without
  // one, the note keeps the Postiz URLs, which is what it did before.
  private blossomServers(): string[] {
    return (process.env.NOSTR_BLOSSOM_SERVERS || '')
      .split(/[\s,]+/)
      .map((server) => server.trim().replace(/\/+$/, ''))
      .filter((server) => /^https?:\/\/\S+$/i.test(server))
      .slice(0, 3);
  }

  // BUD-11: the token is a signed kind 24242 event, base64url without padding.
  // Some servers (khatru based, so haven) decode it with a padded decoder and
  // answer 404, which the caller retries with padding.
  private async blossomAuthorization(
    verb: 'upload' | 'delete',
    sha256: string,
    mimeType: string,
    credential: ChannelCredential,
    padded = false
  ) {
    // A bunker channel has to be asked for this one too, or its media uploads
    // fail while its notes publish.
    const event = await this.signEvent(
      {
        kind: 24242,
        content: `${verb === 'upload' ? 'Upload' : 'Delete'} ${sha256}`,
        tags: [
          ['t', verb],
          ['x', sha256],
          ['m', mimeType],
          ['expiration', String(dayjs().add(10, 'minute').unix())],
        ],
        created_at: dayjs().unix(),
      },
      credential
    );

    const json = Buffer.from(JSON.stringify(event)).toString('base64');
    const token = padded
      ? json
      : json.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

    return `Nostr ${token}`;
  }

  private async uploadToBlossom(
    server: string,
    bytes: Buffer,
    mimeType: string,
    credential: ChannelCredential
  ): Promise<{ url: string; sha256: string }> {
    const sha256 = createHash('sha256').update(bytes).digest('hex');

    for (const padded of [false, true]) {
      try {
        const response = await this.fetch(`${server}/upload`, {
          method: 'PUT',
          headers: {
            Authorization: await this.blossomAuthorization(
              'upload',
              sha256,
              mimeType,
              credential,
              padded
            ),
            'Content-Type': mimeType,
          },
          body: bytes as unknown as BodyInit,
        });

        const descriptor = await response
          .json()
          .catch(() => ({} as { url?: string }));
        if (descriptor?.url) {
          return { url: descriptor.url, sha256 };
        }
      } catch (err) {
        // A server that rejects the unpadded BUD-11 token answers 404 here;
        // the padded form is tried next.
      }
    }

    throw new Error(`Blossom ${server} did not return a blob url`);
  }

  // Uploads every attachment and rewrites its path to the Blossom url, so the
  // signed note does not depend on this Postiz instance staying online. A
  // server that fails keeps the original url for that attachment: losing the
  // post is worse than publishing one that still points here.
  private async mirrorMediaToBlossom(
    post: PostDetails,
    credential: ChannelCredential
  ): Promise<PostDetails> {
    const servers = this.blossomServers();
    if (!servers.length || !post.media?.length) {
      return post;
    }

    const media: MediaContent[] = [];
    for (const item of post.media) {
      try {
        const url = item.path?.startsWith('http')
          ? item.path
          : `${process.env.FRONTEND_URL}/${item.path}`;
        const bytes = await this.readOrFetch(url);
        const extension = item.path.split(/[?#]/)[0];
        const mimeType =
          mime.getType(extension) ||
          (item.type === 'video' ? 'video/mp4' : 'application/octet-stream');

        let uploaded: { url: string; sha256: string } | undefined;
        for (const server of servers) {
          try {
            uploaded = await this.uploadToBlossom(
              server,
              bytes,
              mimeType,
              credential
            );
            break;
          } catch (err) {
            /** try the next server **/
          }
        }

        media.push(uploaded ? { ...item, path: uploaded.url } : item);
      } catch (err) {
        media.push(item);
      }
    }

    return { ...post, media };
  }

  // A relay advertises the size of a whole websocket message in NIP-11, so the
  // event JSON and its wrapper come out of the same budget.
  private relayLimits = new Map<string, { at: number; maxMessageLength?: number }>();

  private nip11Url(relay: string) {
    return relay.replace(/^wss:/i, 'https:').replace(/^ws:/i, 'http:');
  }

  private async relayMessageLimit(relay: string): Promise<number | undefined> {
    const cached = this.relayLimits.get(relay);
    const now = Date.now();
    if (cached && now - cached.at < RELAY_LIMIT_TTL) {
      return cached.maxMessageLength;
    }

    let maxMessageLength: number | undefined;
    try {
      const response = await this.fetch(this.nip11Url(relay), {
        headers: { Accept: 'application/nostr+json' },
      });
      const info = await response.json();
      const value = info?.limitation?.max_message_length;
      if (typeof value === 'number' && value > 0) {
        maxMessageLength = value;
      }
    } catch (err) {
      // A relay that does not answer, or answers something that is not NIP-11,
      // must never stop a post from being attempted.
    }

    this.relayLimits.set(relay, { at: now, maxMessageLength });
    return maxMessageLength;
  }

  // Fails before signing when a note cannot fit any of the channel's relays,
  // so the user gets the reason at publish time instead of a silent rejection.
  protected async assertContentFits(content: string, relays: string[]) {
    const limits = await Promise.all(
      relays.map(async (relay) => ({
        relay,
        limit: await this.relayMessageLimit(relay),
      }))
    );

    const known = limits.filter((item) => !!item.limit);
    if (!known.length) {
      return;
    }

    const strictest = known.reduce((a, b) => (a.limit! <= b.limit! ? a : b));
    const bytes = Buffer.byteLength(content || '', 'utf8');
    const used = bytes + EVENT_OVERHEAD;

    if (used > strictest.limit!) {
      throw new Error(
        `The note is ${bytes} bytes of UTF-8, and the signed event with its envelope needs about ${EVENT_OVERHEAD} more, ` +
          `but ${strictest.relay} accepts at most ${strictest.limit} bytes per message (its NIP-11 max_message_length). ` +
          `Shorten the note to publish it.`
      );
    }
  }

  private async mediaDimensions(
    media: MediaContent
  ): Promise<string | undefined> {
    const path = media.type === 'video' ? media.thumbnail : media.path;
    if (!path) return undefined;
    try {
      const { width, height } = await this.getImageDimensions(path);
      return width && height ? `${width}x${height}` : undefined;
    } catch {
      return undefined;
    }
  }

  // NIP-92: one "imeta" tag per attachment, each key/value pair as its own element.
  private async buildMediaTags(post: PostDetails): Promise<string[][]> {
    const tags: string[][] = [];
    for (const media of post.media || []) {
      const imeta = ['imeta', `url ${media.path}`];
      const alt = (media.alt || '').replace(/\s+/g, ' ').trim();
      if (alt) imeta.push(`alt ${alt}`);
      const mimeType = mime.getType(media.path.split(/[?#]/)[0]);
      if (mimeType) imeta.push(`m ${mimeType}`);
      const dim = await this.mediaDimensions(media);
      if (dim) imeta.push(`dim ${dim}`);
      if (media.type === 'video' && media.thumbnail) {
        imeta.push(`thumb ${media.thumbnail}`);
      }
      tags.push(imeta);
    }
    return tags;
  }

  private hashtagTags(message: string): string[][] {
    // Hashtags are indexed by clients from NIP-24 `t` tags, not from the text.
    // Blank URLs first so `#fragment` inside one is never read as a hashtag.
    const text = (message || '').replace(/\bhttps?:\/\/\S+/gi, ' ');
    const seen = new Set<string>();
    const tags: string[][] = [];
    const regex = new RegExp(
      '(^|[^\\p{L}\\p{N}_])#([\\p{L}\\p{N}_]+)',
      'gu'
    );
    let match: RegExpExecArray | null;
    while ((match = regex.exec(text)) !== null) {
      const tag = match[2];
      const key = tag.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        tags.push(['t', tag]);
      }
    }
    return tags;
  }

  async post(
    id: string,
    accessToken: string,
    postDetails: PostDetails[],
    integration?: Integration
  ): Promise<PostResponse[]> {
    const credential = this.credentialFromToken(accessToken);
    const [firstPost] = postDetails;
    // Blossom first: the note and its imeta tags must carry the blob urls.
    const mirrored = await this.mirrorMediaToBlossom(firstPost, credential);
    const content = this.buildContent(mirrored);
    const settings = (firstPost.settings || {}) as any;
    const article = settings.post_type === 'article';

    await this.assertContentFits(content, this.resolveRelays(integration));

    const mediaTags = await this.buildMediaTags(mirrored);
    const textEvent = await this.signEvent(
      {
        kind: article ? 30023 : 1, // NIP-23 long-form, or a text note
        content,
        tags: article
          ? [...this.articleTags(settings), ...this.hashtagTags(content), ...mediaTags]
          : [
              ...this.mentionTags(firstPost.message),
              ...this.hashtagTags(content),
              ...mediaTags,
            ],
        created_at: Math.floor(Date.now() / 1000),
      },
      credential
    );

    const eventId = await this.publish(
      id,
      textEvent,
      this.resolveRelays(integration)
    );

    return [
      {
        id: firstPost.id,
        postId: String(eventId),
        releaseURL: article
          ? `https://primal.net/a/${nip19.naddrEncode({
              kind: 30023,
              pubkey: id,
              identifier: this.articleSlug(settings),
            })}`
          : `https://primal.net/e/${eventId}`,
        status: 'completed',
      },
    ];
  }

  async comment(
    id: string,
    postId: string,
    lastCommentId: string | undefined,
    accessToken: string,
    postDetails: PostDetails[],
    integration: Integration
  ): Promise<PostResponse[]> {
    const credential = this.credentialFromToken(accessToken);
    const [commentPost] = postDetails;
    const replyToId = lastCommentId || postId;
    const mirrored = await this.mirrorMediaToBlossom(commentPost, credential);
    const content = this.buildContent(mirrored);

    await this.assertContentFits(content, this.resolveRelays(integration));

    const textEvent = await this.signEvent(
      {
        kind: 1, // Text note
        content,
        tags: [
          ['e', replyToId, '', 'reply'],
          ['p', id],
          ...this.mentionTags(commentPost.message).filter(
            ([, pubkey]) => pubkey !== id
          ),
          ...this.hashtagTags(content),
          ...(await this.buildMediaTags(commentPost)),
        ],
        created_at: Math.floor(Date.now() / 1000),
      },
      credential
    );

    const eventId = await this.publish(
      id,
      textEvent,
      this.resolveRelays(integration)
    );

    return [
      {
        id: commentPost.id,
        postId: String(eventId),
        releaseURL: `https://primal.net/e/${eventId}`,
        status: 'completed',
      },
    ];
  }

  // Relays are the only source: every interaction that names this account in a
  // `p` tag is reachable with a filter, so the graph is built from what the
  // relays actually store rather than from an API.
  analyticsDays() {
    return [7, 30, 90];
  }

  // analytics() honours `offset`, so the previous period is loaded the same way.
  analyticsPreviousPeriod = true;

  async analytics(
    id: string,
    accessToken: string,
    date: number,
    offset = 0
  ): Promise<AnalyticsData[]> {
    const end = dayjs().subtract(offset, 'day').endOf('day');
    const start = end.subtract(date - 1, 'day').startOf('day');
    const since = start.unix();
    const until = end.unix();

    const fetchEvents = async (filter: any) => {
      try {
        // maxWait keeps one silent relay from holding the whole panel open.
        return await pool.querySync(this.resolveRelays(), filter, { maxWait: 8000 });
      } catch (err) {
        return [];
      }
    };

    const [interactions, contacts] = await Promise.all([
      fetchEvents({
        kinds: [1, 6, 7, 9735],
        '#p': [id],
        since,
        until,
        limit: 5000,
      }),
      fetchEvents({ kinds: [3], '#p': [id], limit: 5000 }),
    ]);

    const days: string[] = [];
    for (
      let day = start.startOf('day');
      day.isBefore(end);
      day = day.add(1, 'day')
    ) {
      days.push(day.format('YYYY-MM-DD'));
    }

    const dailySeries = (predicate: (event: any) => boolean) => {
      const counts = new Map<string, number>(days.map((day) => [day, 0]));
      for (const event of interactions.filter(predicate)) {
        const day = dayjs.unix(event.created_at).format('YYYY-MM-DD');
        if (counts.has(day)) {
          counts.set(day, (counts.get(day) || 0) + 1);
        }
      }
      return days.map((day) => ({
        date: day,
        total: String(counts.get(day) || 0),
      }));
    };

    return [
      {
        label: 'Reactions',
        percentageChange: 0,
        data: dailySeries((event) => event.kind === 7),
      },
      {
        label: 'Reposts',
        percentageChange: 0,
        data: dailySeries((event) => event.kind === 6),
      },
      {
        label: 'Replies',
        percentageChange: 0,
        // a note that tags the account is a reply unless the account wrote it
        data: dailySeries((event) => event.kind === 1 && event.pubkey !== id),
      },
      {
        label: 'Zaps',
        percentageChange: 0,
        data: dailySeries((event) => event.kind === 9735),
      },
      {
        label: 'Followers',
        percentageChange: 0,
        // a level, not a flow: the latest contact lists that name the account
        aggregation: 'latest',
        data: [
          {
            date: end.format('YYYY-MM-DD'),
            total: String(new Set(contacts.map((event) => event.pubkey)).size),
          },
        ],
      },
    ];
  }
}
