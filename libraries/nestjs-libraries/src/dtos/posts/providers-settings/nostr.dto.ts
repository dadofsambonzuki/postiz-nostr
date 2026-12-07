import { IsIn, IsOptional, IsString, MaxLength, ValidateIf } from 'class-validator';

// NIP-23 long-form is published as an addressable kind 30023 event instead of a
// kind 1 note, so the post needs a title and a `d` identifier.
export class NostrSettingsDto {
  @IsOptional()
  @IsIn(['note', 'article'])
  post_type?: 'note' | 'article';

  @ValidateIf((o) => o.post_type === 'article')
  @IsString()
  @MaxLength(200)
  title?: string;

  @ValidateIf((o) => o.post_type === 'article')
  @IsOptional()
  @IsString()
  @MaxLength(500)
  summary?: string;

  // The `d` tag of the article. Editing a note with the same slug replaces the
  // article on relays that serve addressable events, so it has to stay stable.
  @ValidateIf((o) => o.post_type === 'article')
  @IsOptional()
  @IsString()
  @MaxLength(80)
  slug?: string;
}
