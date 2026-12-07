'use client';

import { FC } from 'react';
import {
  PostComment,
  withProvider,
} from '@gitroom/frontend/components/new-launch/providers/high.order.provider';
import { useSettings } from '@gitroom/frontend/components/launches/helpers/use.values';
import { Input } from '@gitroom/react/form/input';
import { NostrSettingsDto } from '@gitroom/nestjs-libraries/dtos/posts/providers-settings/nostr.dto';
import { useT } from '@gitroom/react/translation/get.transation.service.client';

const NostrSettings: FC = () => {
  const { register, watch } = useSettings();
  const t = useT();
  const postType = watch('post_type');
  const article = postType === 'article';

  return (
    <div className="flex flex-col gap-[15px]">
      <div className="flex flex-col gap-[6px]">
        <label className="text-[14px]">
          {t('nostr_post_type', 'Post type')}
        </label>
        <select
          className="w-full h-[42px] bg-newBgColorInner border border-newTableBorder text-textColor rounded-[8px] px-[12px] outline-none"
          {...register('post_type')}
        >
          <option value="note">{t('nostr_note', 'Short note')}</option>
          <option value="article">
            {t('nostr_article', 'Long-form article (NIP-23)')}
          </option>
        </select>
      </div>

      {article && (
        <>
          <Input
            label={t('nostr_article_title', 'Title')}
            {...register('title')}
          />
          <Input
            label={t('nostr_article_summary', 'Summary')}
            {...register('summary')}
          />
          <Input
            label={t('nostr_article_slug', 'Slug (keeps the same article)')}
            {...register('slug')}
          />
        </>
      )}
    </div>
  );
};

export default withProvider({
  postComment: PostComment.POST,
  minimumCharacters: [],
  SettingsComponent: NostrSettings,
  CustomPreviewComponent: undefined,
  dto: NostrSettingsDto,
  maximumCharacters: 100000,
});
