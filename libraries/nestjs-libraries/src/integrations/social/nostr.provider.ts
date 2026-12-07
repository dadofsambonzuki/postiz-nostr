import {
  AuthTokenDetails,
  MediaContent,
  PostDetails,
  PostResponse,
  SocialProvider,
} from '@gitroom/nestjs-libraries/integrations/social/social.integrations.interface';
import { makeSecureId } from '@gitroom/nestjs-libraries/services/make.secure.id';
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

const PUBLISH_TIMEOUT = 10_000;

export class NostrProvider extends SocialAbstract implements SocialProvider {
  override maxConcurrentJob = 5;
  identifier = 'nostr';
  name = 'Nostr';
  isBetweenSteps = false;
  scopes = [] as string[];
  editor = 'normal' as const;
  toolTip =
    'Paste your Nostr private key as a 64-character hex string — it is stored encrypted with this channel.'

  maxLength() {
    return 100000;
  }

  async customFields() {
    return [
      {
        key: 'password',
        label: 'Nostr private key',
        hint: 'A 64-character hex string, stored encrypted with this channel',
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

  private async publish(pubkey: string, event: any) {
    const results = await Promise.all(
      list.map((relay) => this.publishToRelay(relay, event))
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
    postDetails: PostDetails[]
  ): Promise<PostResponse[]> {
    const { password } = AuthService.verifyJWT(accessToken) as any;
    const [firstPost] = postDetails;

    const textEvent = finalizeEvent(
      {
        kind: 1, // Text note
        content: this.buildContent(firstPost),
        tags: [
          ...this.hashtagTags(this.buildContent(firstPost)),
          ...(await this.buildMediaTags(firstPost)),
        ],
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
          ...this.hashtagTags(this.buildContent(commentPost)),
          ...(await this.buildMediaTags(commentPost)),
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
