import {
  AuthTokenDetails,
  PostDetails,
  PostResponse,
  SocialProvider,
} from '@gitroom/nestjs-libraries/integrations/social/social.integrations.interface';
import { makeSecureId } from '@gitroom/nestjs-libraries/services/make.secure.id';
import dayjs from 'dayjs';
import { SocialAbstract } from '@gitroom/nestjs-libraries/integrations/social.abstract';
import { getPublicKey, Relay, finalizeEvent, nip19, SimplePool } from 'nostr-tools';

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

  async mention(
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
        const decoded = nip19.decode(bech32 as any);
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
        const decoded = nip19.decode(match[1].toLowerCase() as any);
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
        tags: this.mentionTags(firstPost.message),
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
          ...this.mentionTags(commentPost.message).filter(
            ([, pubkey]) => pubkey !== id
          ),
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
