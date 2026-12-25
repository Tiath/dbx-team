// Modified by Tiath for DBX Team Edition
import { Marked, type Tokens } from "marked";
import { normalizeAiMarkdownLink } from "@/lib/ai/aiMarkdown";

export type ChangelogItem = {
  title: string;
  desc: string;
};

export type ChangelogSection = {
  type: string;
  title: string;
  items: ChangelogItem[];
};

export type ChangelogRelease = {
  tag: string;
  name: string;
  date: string;
  markdown?: string;
  sections: ChangelogSection[];
};

export const CHANGELOG_MARKDOWN_CLASS = [
  "changelog-markdown select-text break-words text-xs leading-relaxed text-muted-foreground",
  "[&_a]:text-primary [&_a]:underline [&_a]:underline-offset-2",
  "[&_blockquote]:my-2 [&_blockquote]:border-l-2 [&_blockquote]:border-border [&_blockquote]:pl-3 [&_blockquote]:italic",
  "[&_h1]:mt-3 [&_h1]:mb-1.5 [&_h1]:text-sm [&_h1]:font-semibold [&_h1]:text-foreground [&_h1:first-child]:mt-0",
  "[&_h2]:mt-3 [&_h2]:mb-1.5 [&_h2]:text-xs [&_h2]:font-semibold [&_h2]:text-foreground [&_h2:first-child]:mt-0",
  "[&_h3]:mt-3 [&_h3]:mb-1.5 [&_h3]:text-xs [&_h3]:font-semibold [&_h3]:text-foreground [&_h3:first-child]:mt-0",
  "[&_h4]:mt-2.5 [&_h4]:mb-1 [&_h4]:text-xs [&_h4]:font-medium [&_h4]:text-foreground [&_h4:first-child]:mt-0",
  "[&_hr]:my-3 [&_hr]:border-border/60",
  "[&_li]:leading-relaxed [&_li>p]:my-1",
  "[&_ol]:my-1.5 [&_ol]:list-decimal [&_ol]:space-y-1.5 [&_ol]:pl-4",
  "[&_p]:my-1.5 [&_p:first-child]:mt-0 [&_p:last-child]:mb-0",
  "[&_strong]:font-semibold [&_strong]:text-foreground",
  "[&_ul]:my-1.5 [&_ul]:list-disc [&_ul]:space-y-1.5 [&_ul]:pl-4",
].join(" ");

const CHANGELOG_INLINE_CODE_CLASS = "changelog-inline-code rounded border border-border/70 bg-muted px-1.5 py-0.5 font-mono text-[11px] text-foreground break-words";
const CHANGELOG_PRE_CLASS = "changelog-code-block my-2 overflow-x-auto rounded-md border border-border/80 bg-muted/80 p-3 font-mono text-[11px] leading-relaxed text-foreground dark:bg-background/80";
const CHANGELOG_PRE_CODE_CLASS = "block bg-transparent p-0 font-mono text-[11px] leading-relaxed text-inherit whitespace-pre";

function escapeChangelogHtml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

const changelogMarked = new Marked({
  breaks: true,
  gfm: true,
  renderer: {
    codespan({ text }: Tokens.Codespan) {
      return `<code class="${CHANGELOG_INLINE_CODE_CLASS}">${escapeChangelogHtml(text)}</code>`;
    },
    code({ text, lang }) {
      const language = (lang || "").trim().split(/\s+/, 1)[0] || "";
      const langAttr = language ? ` data-lang="${escapeChangelogHtml(language)}"` : "";
      const normalizedCode = text.replace(/\n$/, "");
      return `<pre class="${CHANGELOG_PRE_CLASS}"${langAttr}><code class="${CHANGELOG_PRE_CODE_CLASS}">${escapeChangelogHtml(normalizedCode)}</code></pre>`;
    },
    html({ text }: Tokens.HTML | Tokens.Tag) {
      if (/^<!--[\s\S]*-->$/.test(text.trim())) {
        return "";
      }
      return escapeChangelogHtml(text);
    },
    link({ href, title, tokens }: Tokens.Link) {
      const label = this.parser.parseInline(tokens);
      const safeHref = normalizeAiMarkdownLink(href);
      if (!safeHref) return label;
      const titleAttr = title ? ` title="${escapeChangelogHtml(title)}"` : "";
      return `<a href="${escapeChangelogHtml(safeHref)}"${titleAttr} target="_blank" rel="noopener noreferrer">${label}</a>`;
    },
    image({ text }) {
      return escapeChangelogHtml(text);
    },
    table({ header, rows, align }: Tokens.Table) {
      const renderCell = (cell: Tokens.TableCell, tag: "th" | "td", colIndex: number): string => {
        const content = this.parser.parseInline(cell.tokens);
        const alignAttr = align?.[colIndex] ? ` align="${escapeChangelogHtml(align[colIndex]!)}"` : "";
        const cellClass = tag === "th" ? "border border-border bg-muted/40 px-2 py-1 text-left font-medium text-foreground" : "border border-border px-2 py-1";
        return `<${tag}${alignAttr} class="${cellClass}">${content}</${tag}>`;
      };
      const thead = header.length > 0 ? `<thead><tr>${header.map((cell, i) => renderCell(cell, "th", i)).join("")}</tr></thead>` : "";
      const tbodyRows = rows.map((row) => `<tr>${row.map((cell, i) => renderCell(cell, "td", i)).join("")}</tr>`).join("");
      return `<div class="my-2 overflow-x-auto"><table class="w-full border-collapse">${thead}<tbody>${tbodyRows}</tbody></table></div>`;
    },
  },
});

export function stripRedundantReleaseHeading(markdown: string, tag?: string, name?: string): string {
  const normalized = markdown.replace(/\r\n/g, "\n").trim();
  if (!normalized) return "";
  const newlineIndex = normalized.indexOf("\n");
  const firstLine = (newlineIndex === -1 ? normalized : normalized.slice(0, newlineIndex)).trim();
  const rest = newlineIndex === -1 ? "" : normalized.slice(newlineIndex + 1);
  const headingMatch = firstLine.match(/^#{1,2}\s+(.+)$/);
  if (headingMatch) {
    const headingText = headingMatch[1]!.trim();
    const headingLower = headingText.toLowerCase();
    const tagLower = (tag || "").trim().toLowerCase();
    const nameLower = (name || "").trim().toLowerCase();
    const matchesRelease = (Boolean(nameLower) && headingLower === nameLower) || (Boolean(tagLower) && (headingLower === tagLower || headingLower.includes(tagLower)));
    if (matchesRelease) {
      return rest.trim();
    }
  }
  return normalized;
}

export function hasFencedCodeBlock(markdown: string): boolean {
  return /^[ \t]{0,3}(?:`{3,}[^`\r\n]*|~{3,}[^\r\n]*)$/m.test(markdown);
}

function parseLineFenceMarker(line: string): { char: "`" | "~"; length: number } | null {
  const trimmed = line.trimStart();
  const first = trimmed[0];
  if (first !== "`" && first !== "~") return null;
  let length = 0;
  while (trimmed[length] === first) length += 1;
  if (length < 3) return null;
  if (first === "`" && trimmed.slice(length).includes("`")) return null;
  return { char: first, length };
}

function isClosingFenceLine(line: string, fence: { char: "`" | "~"; length: number }): boolean {
  const trimmed = line.trimStart();
  let length = 0;
  while (trimmed[length] === fence.char) length += 1;
  return length >= fence.length && trimmed.slice(length).trim() === "";
}

function reconstructMarkdownFromLegacySections(release: ChangelogRelease): string | null {
  let sawFence = false;
  for (const section of release.sections) {
    for (const item of section.items) {
      if (parseLineFenceMarker(item.title)) {
        sawFence = true;
        break;
      }
    }
    if (sawFence) break;
  }
  if (!sawFence) return null;

  const blocks: string[] = [];
  for (const section of release.sections) {
    const lines: string[] = [];
    if (section.title && section.title !== "DBX Team Edition") {
      lines.push(`### ${section.title}`);
    }
    let activeFence: { char: "`" | "~"; length: number } | null = null;
    for (const item of section.items) {
      const rawLine = item.desc ? `${item.title} — ${item.desc}` : item.title;
      if (activeFence) {
        lines.push(rawLine);
        if (isClosingFenceLine(rawLine, activeFence)) {
          activeFence = null;
        }
        continue;
      }
      const fence = parseLineFenceMarker(rawLine);
      if (fence) {
        activeFence = fence;
        lines.push(rawLine);
        continue;
      }
      lines.push(`- ${rawLine}`);
    }
    if (activeFence) {
      lines.push(activeFence.char.repeat(activeFence.length));
    }
    if (lines.length > 0) {
      blocks.push(lines.join("\n"));
    }
  }
  return blocks.join("\n\n").trim() || null;
}

export function resolveChangelogReleaseMarkdown(release: ChangelogRelease, teamMode = false): string | null {
  if (typeof release.markdown === "string" && release.markdown.trim()) {
    const cleaned = stripRedundantReleaseHeading(release.markdown, release.tag, release.name);
    if (!cleaned) return null;
    if (teamMode || /-team\./i.test(release.tag) || hasFencedCodeBlock(cleaned) || release.sections.length === 0) {
      return cleaned;
    }
    return null;
  }
  return reconstructMarkdownFromLegacySections(release);
}

export function renderChangelogMarkdownHtml(markdown: string): string {
  const trimmed = markdown.trim();
  if (!trimmed) return "";
  try {
    return changelogMarked.parse(trimmed) as string;
  } catch {
    return escapeChangelogHtml(trimmed);
  }
}

/** One row of the published changelog index: no release body. */
export type ChangelogReleaseSummary = {
  tag: string;
  name: string;
  date: string;
};

export type ChangelogIndexData = {
  updatedAt: string;
  releases: ChangelogReleaseSummary[];
};

export type ChangelogData = {
  updatedAt: string;
  releases: ChangelogRelease[];
};

export type ChangelogLang = "en" | "cn";

const feedCache = new Map<ChangelogLang, Promise<ChangelogData>>();
const indexCache = new Map<ChangelogLang, Promise<ChangelogIndexData>>();
const releaseCache = new Map<string, Promise<ChangelogRelease>>();

function releaseCacheKey(lang: ChangelogLang, tag: string) {
  return `${lang}\u0000${tag}`;
}

/**
 * Drop cached changelog payloads so the next read goes back to R2. A release
 * body is cached per tag, so clearing one language has to clear each of its tags.
 */
export function clearChangelogCache(lang?: ChangelogLang) {
  if (!lang) {
    feedCache.clear();
    indexCache.clear();
    releaseCache.clear();
    return;
  }
  feedCache.delete(lang);
  indexCache.delete(lang);
  const prefix = `${lang}\u0000`;
  // Map iterators tolerate deleting the entry being visited.
  for (const key of releaseCache.keys()) {
    if (key.startsWith(prefix)) releaseCache.delete(key);
  }
}

export function createLatestRequestGuard() {
  let latestRequestId = 0;
  return {
    begin: () => ++latestRequestId,
    isCurrent: (requestId: number) => requestId === latestRequestId,
  };
}

export function changelogLangFromLocale(locale: string): ChangelogLang {
  return locale === "zh-CN" || locale === "zh-TW" ? "cn" : "en";
}

const TEAM_EDITION_CHANGELOG_URL = "https://github.com/Tiath/dbx-team/blob/main/CHANGELOG.md";
const TEAM_EDITION_RELEASES_TAG_BASE = "https://github.com/Tiath/dbx-team/releases/tag";

export function changelogWebsiteUrl(lang: ChangelogLang, teamMode = false): string {
  if (teamMode) {
    return TEAM_EDITION_CHANGELOG_URL;
  }
  return `https://dbxio.com/${lang}/changelog`;
}

export function changelogReleaseUrl(tag: string, teamMode = false): string {
  if (teamMode || /-team\./i.test(tag)) {
    return `${TEAM_EDITION_RELEASES_TAG_BASE}/${encodeURIComponent(tag)}`;
  }
  return `https://github.com/t8y2/dbx/releases/tag/${encodeURIComponent(tag)}`;
}

/**
 * Tag to show in version lists. A beta promoted to stable is not renamed —
 * the release keeps its beta tag while its name already reads `DBX vX.Y.Z` —
 * so a stable user would read a beta identifier for what is actually the
 * stable release (#14739). Genuine beta releases never reach the index
 * (the sync only keeps non-prerelease releases), so a `-beta.` tag here is
 * always a promoted build: show its stable base version. The raw tag stays
 * the fetch and link key; only the label changes.
 */
export function displayChangelogTag(tag: string): string {
  const trimmed = tag.trim();
  const match = trimmed.match(/^(v[0-9]+\.[0-9]+\.[0-9]+)-beta\..*$/);
  return match ? match[1] : trimmed;
}

function cached<T>(cache: Map<string, Promise<T>>, key: string, load: () => Promise<T>, force: boolean): Promise<T> {
  if (force) cache.delete(key);
  let pending = cache.get(key);
  if (!pending) {
    pending = load().catch((error) => {
      cache.delete(key);
      throw error;
    });
    cache.set(key, pending);
  }
  return pending;
}

/**
 * Version list only (`changelog/index-<lang>.json`, a few kilobytes). The full
 * feed carries every release body and is megabytes, so any UI that only lists
 * versions reads the index instead of downloading all release notes.
 */
export async function fetchChangelogIndex(lang: ChangelogLang, options: { force?: boolean } = {}): Promise<ChangelogIndexData> {
  return cached(indexCache, lang, () => loadChangelogIndex(lang), options.force === true);
}

/** Release body for one version (`changelog/releases-<lang>/<tag>.json`). */
export async function fetchChangelogRelease(lang: ChangelogLang, tag: string, options: { force?: boolean } = {}): Promise<ChangelogRelease> {
  return cached(releaseCache, releaseCacheKey(lang, tag), () => loadChangelogRelease(lang, tag), options.force === true);
}

/** Full feed in one request; kept for callers that need every release body at once. */
export async function fetchChangelog(lang: ChangelogLang, options: { force?: boolean } = {}): Promise<ChangelogData> {
  return cached(feedCache, lang, () => loadChangelog(lang), options.force === true);
}

async function loadChangelogIndex(lang: ChangelogLang): Promise<ChangelogIndexData> {
  const { fetchChangelogIndex: fetchIndexViaBackend } = await import("@/lib/backend/api");
  const data = await fetchIndexViaBackend(lang);
  if (!data || !Array.isArray(data.releases)) {
    throw new Error("Invalid changelog index payload");
  }

  return {
    updatedAt: typeof data.updatedAt === "string" ? data.updatedAt : "",
    releases: data.releases.filter((release) => release && typeof release.tag === "string"),
  };
}

async function loadChangelogRelease(lang: ChangelogLang, tag: string): Promise<ChangelogRelease> {
  const { fetchChangelogRelease: fetchReleaseViaBackend } = await import("@/lib/backend/api");
  const data = await fetchReleaseViaBackend(lang, tag);
  if (!data || typeof data.tag !== "string") {
    throw new Error("Invalid changelog release payload");
  }

  return {
    tag: data.tag,
    name: typeof data.name === "string" ? data.name : "",
    date: typeof data.date === "string" ? data.date : "",
    markdown: typeof data.markdown === "string" ? data.markdown : undefined,
    sections: Array.isArray(data.sections) ? data.sections.filter((section) => section && Array.isArray(section.items)) : [],
  };
}

async function loadChangelog(lang: ChangelogLang): Promise<ChangelogData> {
  const { fetchChangelog: fetchChangelogViaBackend } = await import("@/lib/backend/api");
  const data = await fetchChangelogViaBackend(lang);
  if (!data || !Array.isArray(data.releases)) {
    throw new Error("Invalid changelog payload");
  }

  return {
    updatedAt: typeof data.updatedAt === "string" ? data.updatedAt : "",
    releases: data.releases.filter((release) => release && typeof release.tag === "string"),
  };
}
