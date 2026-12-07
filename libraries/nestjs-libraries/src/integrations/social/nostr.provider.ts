import {
  AuthTokenDetails,
  PostDetails,
  PostResponse,
  SocialProvider,
} from '@gitroom/nestjs-libraries/integrations/social/social.integrations.interface';
import { makeSecureId } from '@gitroom/nestjs-libraries/services/make.secure.id';
import dayjs from 'dayjs';
import { SocialAbstract } from '@gitroom/nestjs-libraries/integrations/social.abstract';
import {
  getPublicKey,
  Relay,
  finalizeEvent,
  SimplePool,
  nip19,
} from 'nostr-tools';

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

export class NostrProvider extends SocialAbstract implements SocialProvider {
  override maxConcurrentJob = 5;
  identifier = 'nostr';
  name = 'Nostr';
  isBetweenSteps = false;
  scopes = [] as string[];
  editor = 'normal' as const;
  toolTip = 'Make sure you private a HEX key of your Nostr private key, you can get it from websites like iris.to'

  maxLength() {
    return 100000;
  }

  async customFields() {
    return [
      {
        key: 'password',
        label: 'Nostr private key (nsec1… or 64-character hex)',
        validation: `/^\\s*(nsec1[02-9ac-hj-np-z]{58}|[0-9a-fA-F]{64})\\s*$/`,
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
    let body: { password?: string };
    try {
      body = JSON.parse(Buffer.from(params.code, 'base64').toString());
    } catch {
      return 'Could not read the connection details. Close this window and try connecting again.';
    }

    const parsed = this.normaliseSecretKey(body?.password || '');
    if ('error' in parsed) {
      return parsed.error;
    }

    const pubkey = getPublicKey(this.secretKey(parsed.hex));

    let user: any = {};
    try {
      user = await this.findRelayInformation(pubkey);
    } catch {
      user = {};
    }

    return {
      id: pubkey,
      name: user.display_name || user.displayName || user.name || 'No Name',
      // Store the canonical hex form so keys connected before this change keep
      // working, and new nsec connections sign exactly the same way.
      accessToken: AuthService.signJWT({ password: parsed.hex }),
      refreshToken: '',
      expiresIn: dayjs().add(200, 'year').unix() - dayjs().unix(),
      picture: user?.picture || '',
      username: nip19.npubEncode(pubkey),
    };
  }

  private buildContent(post: PostDetails): string {
    const mediaContent = post.media?.map((m) => m.path).join('\n\n') || '';
    return mediaContent
      ? `${post.message}\n\n${mediaContent}`
      : post.message;
  }

  async post(
    id: string,
    accessToken: string,
    postDetails: PostDetails[]
  ): Promise<PostResponse[]> {
    const { password } = AuthService.verifyJWT(accessToken) as any;
    const [firstPost] = postDetails;

    const textEvent = finalizeEvent(
      {
        kind: 1, // Text note
        content: this.buildContent(firstPost),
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

    const textEvent = finalizeEvent(
      {
        kind: 1, // Text note
        content: this.buildContent(commentPost),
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
