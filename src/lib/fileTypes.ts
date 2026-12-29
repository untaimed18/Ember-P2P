import * as m from '$lib/paraglide/messages';

/**
 * The file-type categories a user can filter by: the Library's type filter and
 * the category bar in Browse Friend both read from here, so a file lands in the
 * same bucket in either place.
 *
 * Option values are stable English keys, never translated: the Library
 * persists the selected value, and a translated key would stop matching as
 * soon as the locale changed. Use {@link fileTypeFilterLabel} for display.
 */
export const FILE_TYPE_FILTERS = ['All', 'Audio', 'Video', 'Image', 'Archive', 'Document', 'Program', 'CD/DVD', 'Collection'] as const;
export type FileTypeFilter = (typeof FILE_TYPE_FILTERS)[number];
export type FileTypeKey = Exclude<FileTypeFilter, 'All'>;

const AUDIO_EXTS: ReadonlySet<string> = new Set([
  'aac','ac3','aif','aifc','aiff','amr','ape','au','aud','audio','cda',
  'dmf','dsm','dts','far','flac','it','m1a','m2a','m4a','mdl','med',
  'mid','midi','mka','mod','mp1','mp2','mp3','mpa','mpc','mtm','ogg',
  'opus','psm','ptm','ra','rmi','s3m','snd','stm','umx','wav','wma','xm',
  'dff','dsf','m4r','oga','tak','tta','weba','wv','kar','mxm','vdjstems',
]);
const VIDEO_EXTS: ReadonlySet<string> = new Set([
  '3g2','3gp','3gp2','3gpp','amv','asf','avi','bik','divx','dvr-ms',
  'flc','fli','flic','flv','hdmov','ifo','m1v','m2t','m2ts','m2v',
  'm4b','m4v','mkv','mov','movie','mp1v','mp2v','mp4','mpe','mpeg',
  'mpg','mpv','mpv1','mpv2','ogm','pva','qt','ram','ratdvd','rm',
  'rmm','rmvb','rv','smil','smk','swf','tp','ts','vid','video','vob',
  'vp6','webm','wm','wmv','xvid','f4v','mts','mxf','ogv','cdg',
]);
const IMAGE_EXTS: ReadonlySet<string> = new Set([
  'bmp','emf','gif','ico','jfif','jpe','jpeg','jpg','pct','pcx','pic',
  'pict','png','psd','psp','svg','tga','tif','tiff','webp','wmf','wmp','xif',
  'ai','arw','avif','cr2','cr3','dng','eps','heic','heif','jp2','jxl','nef',
]);
const ARCHIVE_EXTS: ReadonlySet<string> = new Set([
  '7z','ace','alz','arc','arj','bz2','cab','cbr','cbz','gz','hqx',
  'lha','lzh','msi','pak','par','par2','rar','sit','sitx','tar',
  'tbz2','tgz','xpi','xz','z','zip',
  'cb7','cbt','lz','lzma','tbz','txz','zipx','zst',
]);
const DOCUMENT_EXTS: ReadonlySet<string> = new Set([
  'chm','css','diz','doc','docx','dot','djvu','epub','hlp','htm',
  'html','lit','mobi','azw','nfo','ods','odt','odp','pdf','pps',
  'ppt','pptx','ps','rtf','text','txt','wri','xls','xlsx','xml',
  'ass','azw3','csv','docm','fb2','idx','log','md','pptm','smi','srt',
  'ssa','vtt','xlsm','gp3','gp4','gp5','gpx','md5','sfv','torrent',
]);
/** Same set as `search::index::infer_file_type`'s Program arm (eMule
 *  ED2KFT_PROGRAM and later kinds). */
const PROGRAM_EXTS: ReadonlySet<string> = new Set([
  'apk','app','bat','cmd','com','deb','exe','hta','js','jse','msc',
  'rpm','scr','vbe','vbs','wsf','wsh','appimage','ipk','jar','msix','ps1',
]);
const CD_DVD_EXTS: ReadonlySet<string> = new Set([
  'bin','bwa','bwi','bws','bwt','ccd','cue','dmg','img','iso',
  'mdf','mds','nrg','sub','toast','cdi','chd','isz','vhd','vhdx',
]);
/** Same extension as `search::index::infer_file_type`'s Collection arm. A
 *  `.txt` link list stays a Document. */
const COLLECTION_EXTS: ReadonlySet<string> = new Set(['emulecollection']);

/** Extension of the last path segment, without the dot; `''` for none, a
 *  dotfile (`.nfo`) or a trailing dot. Accepts `/` and `\` separators. */
export function extensionFromPath(path: string): string {
  const base = path.replace(/^.*[/\\]/, '');
  const dot = base.lastIndexOf('.');
  if (dot <= 0 || dot === base.length - 1) return '';
  return base.slice(dot + 1);
}

/** What the networks call each category: eMule's `FT_FILETYPE` strings, as
 *  `search::index::infer_file_type` gives them. */
const NETWORK_TYPES: Readonly<Record<FileTypeKey, string>> = {
  Audio: 'Audio',
  Video: 'Video',
  Image: 'Image',
  Archive: 'Arc',
  Document: 'Doc',
  Program: 'Pro',
  'CD/DVD': 'Iso',
  Collection: 'EmuleCollection',
};
const KNOWN_NETWORK_TYPES: ReadonlySet<string> = new Set(Object.values(NETWORK_TYPES));

/** The type of a search result as the networks call it: by its extension, or
 *  as `published` with it; `''` when neither is one of Ember's types. What
 *  follows the last dot of a name may be no extension at all ("To.Love"), and
 *  eMule shows nothing for those either. */
export function networkFileType(ext: string | null | undefined, published: string | null | undefined): string {
  const key = fileTypeKey(ext ?? '');
  if (key) return NETWORK_TYPES[key];
  return published && KNOWN_NETWORK_TYPES.has(published) ? published : '';
}

/** Category for an extension (no dot, any case); `''` when it fits none, which
 *  only the `All` filter matches. */
export function fileTypeKey(ext: string): FileTypeKey | '' {
  const lower = ext.toLowerCase();
  if (AUDIO_EXTS.has(lower)) return 'Audio';
  if (VIDEO_EXTS.has(lower)) return 'Video';
  if (IMAGE_EXTS.has(lower)) return 'Image';
  if (ARCHIVE_EXTS.has(lower)) return 'Archive';
  if (DOCUMENT_EXTS.has(lower)) return 'Document';
  if (PROGRAM_EXTS.has(lower)) return 'Program';
  if (CD_DVD_EXTS.has(lower)) return 'CD/DVD';
  if (COLLECTION_EXTS.has(lower)) return 'Collection';
  return '';
}

export function fileTypeFilterLabel(filter: FileTypeFilter): string {
  switch (filter) {
    case 'All': return m.library_all_types();
    case 'Audio': return m.library_type_audio();
    case 'Video': return m.library_type_video();
    case 'Image': return m.library_type_image();
    case 'Archive': return m.library_type_archive();
    case 'Document': return m.library_type_document();
    case 'Program': return m.library_type_program();
    case 'CD/DVD': return m.library_type_cd_dvd();
    case 'Collection': return m.library_type_collection();
  }
}
