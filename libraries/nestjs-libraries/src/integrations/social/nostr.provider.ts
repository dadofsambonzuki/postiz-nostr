import {
  AnalyticsData,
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

  // The relays the channel reads from. A parallel PR makes this come from the
  // channel's settings and NOSTR_RELAYS; analytics only needs the list.
  private relayList(): string[] {
    return list;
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
        return await pool.querySync(this.relayList(), filter, { maxWait: 8000 });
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
