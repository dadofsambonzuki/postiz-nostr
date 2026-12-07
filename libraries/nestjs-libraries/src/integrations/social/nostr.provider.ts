import {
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
  private blossomAuthorization(
    verb: 'upload' | 'delete',
    sha256: string,
    mimeType: string,
    secretKey: Uint8Array,
    padded = false
  ) {
    const event = finalizeEvent(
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
      secretKey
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
    secretKey: Uint8Array
  ): Promise<{ url: string; sha256: string }> {
    const sha256 = createHash('sha256').update(bytes).digest('hex');

    for (const padded of [false, true]) {
      try {
        const response = await this.fetch(`${server}/upload`, {
          method: 'PUT',
          headers: {
            Authorization: this.blossomAuthorization(
              'upload',
              sha256,
              mimeType,
              secretKey,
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
    secretKey: Uint8Array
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
              secretKey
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

  async post(
    id: string,
    accessToken: string,
    postDetails: PostDetails[]
  ): Promise<PostResponse[]> {
    const { password } = AuthService.verifyJWT(accessToken) as any;
    const [firstPost] = postDetails;
    const secretKey = this.secretKey(password);
    const mirrored = await this.mirrorMediaToBlossom(firstPost, secretKey);

    const textEvent = finalizeEvent(
      {
        kind: 1, // Text note
        content: this.buildContent(mirrored),
        tags: [],
        created_at: Math.floor(Date.now() / 1000),
      },
      secretKey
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
    const secretKey = this.secretKey(password);
    const mirrored = await this.mirrorMediaToBlossom(commentPost, secretKey);

    const textEvent = finalizeEvent(
      {
        kind: 1, // Text note
        content: this.buildContent(mirrored),
        tags: [
          ['e', replyToId, '', 'reply'],
          ['p', id],
        ],
        created_at: Math.floor(Date.now() / 1000),
      },
      secretKey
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
