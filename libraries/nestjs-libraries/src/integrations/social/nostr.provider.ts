import {
  AuthTokenDetails,
  PostDetails,
  PostResponse,
  SocialProvider,
} from '@gitroom/nestjs-libraries/integrations/social/social.integrations.interface';
import { makeSecureId } from '@gitroom/nestjs-libraries/services/make.secure.id';
import dayjs from 'dayjs';
import { SocialAbstract } from '@gitroom/nestjs-libraries/integrations/social.abstract';
import { getPublicKey, Relay, finalizeEvent, SimplePool } from 'nostr-tools';

import WebSocket from 'ws';
import { AuthService } from '@gitroom/helpers/auth/auth.service';
import { Integration } from '@prisma/client';

// @ts-ignore
global.WebSocket = WebSocket;

const list = [
  'wss://nos.lol',
  'wss://relay.damus.io',
  'wss://relay.snort.social',
  'wss://temp.iris.to',
  'wss://vault.iris.to',
];

const pool = new SimplePool();

// Relay limits do not change often, and a scheduled run must not fetch NIP-11
// for every post.
const RELAY_LIMIT_TTL = 60 * 60 * 1000;

// The ["EVENT", …] wrapper plus the id, pubkey, signature and tags.
const EVENT_OVERHEAD = 1000;

export class NostrProvider extends SocialAbstract implements SocialProvider {
  override maxConcurrentJob = 5;
  identifier = 'nostr';
  name = 'Nostr';
  isBetweenSteps = false;
  scopes = [] as string[];
  editor = 'normal' as const;
  toolTip = 'Make sure you private a HEX key of your Nostr private key, you can get it from websites like iris.to'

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
        label: 'Nostr private key',
        validation: `/^.{3,}$/`,
        type: 'password' as const,
      },
    ];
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

  private secretKey(password: string) {
    return Uint8Array.from(
      (password.match(/.{1,2}/g) || []).map((byte: any) => parseInt(byte, 16))
    );
  }

  private async findRelayInformation(pubkey: string) {
    // This queries ALL relays in parallel and resolves with
    // the first matching event from ANY relay.
    const evt = await pool.get(list, {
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

  private async publish(pubkey: string, event: any) {
    let id = '';
    for (const relay of list) {
      try {
        const relayInstance = await Relay.connect(relay);
        const value = new Promise<any>((resolve) => {
          relayInstance.subscribe([{ kinds: [1], authors: [pubkey] }], {
            eoseTimeout: 6000,
            onevent: (event) => {
              resolve(event);
            },
            oneose: () => {
              resolve({});
            },
            onclose: () => {
              resolve({});
            },
          });
        });

        await relayInstance.publish(event);
        const all = await value;
        relayInstance.close();
        // relayInstance.close();
        id = id || all?.id;
      } catch (err) {
        /**empty**/
      }
    }

    return id;
  }

  async authenticate(params: {
    code: string;
    codeVerifier: string;
    refresh?: string;
  }) {
    try {
      const body = JSON.parse(Buffer.from(params.code, 'base64').toString());

      const pubkey = getPublicKey(this.secretKey(body.password));

      const user = await this.findRelayInformation(pubkey);

      return {
        id: pubkey,
        name: user.display_name || user.displayName || user.name || 'No Name',
        accessToken: AuthService.signJWT({ password: body.password }),
        refreshToken: '',
        expiresIn: dayjs().add(200, 'year').unix() - dayjs().unix(),
        picture: user?.picture || '',
        username: user.name || 'nousername',
      };
    } catch (e) {
      console.log(e);
      return 'Invalid credentials';
    }
  }

  private buildContent(post: PostDetails): string {
    const mediaContent = post.media?.map((m) => m.path).join('\n\n') || '';
    return mediaContent
      ? `${post.message}\n\n${mediaContent}`
      : post.message;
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

  async post(
    id: string,
    accessToken: string,
    postDetails: PostDetails[]
  ): Promise<PostResponse[]> {
    const { password } = AuthService.verifyJWT(accessToken) as any;
    const [firstPost] = postDetails;
    const content = this.buildContent(firstPost);

    await this.assertContentFits(content, list);

    const textEvent = finalizeEvent(
      {
        kind: 1, // Text note
        content,
        tags: [],
        created_at: Math.floor(Date.now() / 1000),
      },
      this.secretKey(password)
    );

    const eventId = await this.publish(id, textEvent);

    return [
      {
        id: firstPost.id,
        postId: String(eventId),
        releaseURL: `https://primal.net/e/${eventId}`,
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
    const { password } = AuthService.verifyJWT(accessToken) as any;
    const [commentPost] = postDetails;
    const replyToId = lastCommentId || postId;
    const content = this.buildContent(commentPost);

    await this.assertContentFits(content, list);

    const textEvent = finalizeEvent(
      {
        kind: 1, // Text note
        content,
        tags: [
          ['e', replyToId, '', 'reply'],
          ['p', id],
        ],
        created_at: Math.floor(Date.now() / 1000),
      },
      this.secretKey(password)
    );

    const eventId = await this.publish(id, textEvent);

    return [
      {
        id: commentPost.id,
        postId: String(eventId),
        releaseURL: `https://primal.net/e/${eventId}`,
        status: 'completed',
      },
    ];
  }
}
