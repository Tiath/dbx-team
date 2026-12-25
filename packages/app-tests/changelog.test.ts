import { describe, expect, test } from "vitest";
import { changelogReleaseUrl, changelogWebsiteUrl, createLatestRequestGuard, hasFencedCodeBlock, renderChangelogMarkdownHtml, resolveChangelogReleaseMarkdown, stripRedundantReleaseHeading } from "../../apps/desktop/src/lib/app/changelog";

describe("latest changelog request guard", () => {
  test("invalidates older requests when a new load starts", () => {
    const guard = createLatestRequestGuard();
    const englishRequest = guard.begin();
    const chineseRequest = guard.begin();

    expect(guard.isCurrent(englishRequest)).toBe(false);
    expect(guard.isCurrent(chineseRequest)).toBe(true);
  });
});

describe("changelog external URLs", () => {
  test("points website changelog URL to Tiath/dbx-team CHANGELOG.md in team mode", () => {
    expect(changelogWebsiteUrl("cn", false)).toBe("https://dbxio.com/cn/changelog");
    expect(changelogWebsiteUrl("en", false)).toBe("https://dbxio.com/en/changelog");
    expect(changelogWebsiteUrl("cn", true)).toBe("https://github.com/Tiath/dbx-team/blob/main/CHANGELOG.md");
    expect(changelogWebsiteUrl("en", true)).toBe("https://github.com/Tiath/dbx-team/blob/main/CHANGELOG.md");
  });

  test("points release tag URL to Tiath/dbx-team releases in team mode or for -team tags", () => {
    expect(changelogReleaseUrl("v0.6.84", false)).toBe("https://github.com/t8y2/dbx/releases/tag/v0.6.84");
    expect(changelogReleaseUrl("v0.6.84-team.6", false)).toBe("https://github.com/Tiath/dbx-team/releases/tag/v0.6.84-team.6");
    expect(changelogReleaseUrl("v0.6.84", true)).toBe("https://github.com/Tiath/dbx-team/releases/tag/v0.6.84");
  });
});

describe("changelog markdown code block rendering", () => {
  test("strips redundant top-level release title while preserving h3 sections", () => {
    const md = "## DBX Team Edition v0.6.84-team.5.2\n\n### 本次更新亮点 / What's New\n\n- Fix `route_gate.rs`";
    expect(stripRedundantReleaseHeading(md, "v0.6.84-team.5.2", "DBX Team Edition v0.6.84-team.5.2")).toBe("### 本次更新亮点 / What's New\n\n- Fix `route_gate.rs`");
    expect(stripRedundantReleaseHeading("### 新功能\n- Foo", "v0.6.84", "DBX v0.6.84")).toBe("### 新功能\n- Foo");
  });

  test("detects fenced code blocks without matching single-line inline backticks", () => {
    expect(hasFencedCodeBlock("Use `docker compose up -d` or ```inline``` here")).toBe(false);
    expect(hasFencedCodeBlock("```bash\ndocker compose up -d\n```")).toBe(true);
  });

  test("resolves full markdown for team releases and legacy split code-fence sections", () => {
    const teamRelease = {
      tag: "v0.6.84-team.5.2",
      name: "DBX Team Edition v0.6.84-team.5.2",
      date: "2026-12-24",
      markdown: "## DBX Team Edition v0.6.84-team.5.2\n\n```bash\nhelm upgrade --install dbx-team ./deploy/helm/dbx-team \\\n  -n dbx-team \\\n  --set mode=cluster\n```",
      sections: [],
    };
    const resolved = resolveChangelogReleaseMarkdown(teamRelease, true);
    expect(resolved).toContain("```bash");
    expect(resolved).toContain("  -n dbx-team \\");
    expect(resolved).toContain("  --set mode=cluster");

    const plainUpstreamRelease = {
      tag: "v0.6.84",
      name: "DBX v0.6.84",
      date: "2026-12-20",
      markdown: "### 新功能\n- **Foo** — Bar",
      sections: [{ type: "added", title: "新功能", items: [{ title: "Foo", desc: "Bar" }] }],
    };
    expect(resolveChangelogReleaseMarkdown(plainUpstreamRelease, false)).toBeNull();

    const legacySplitRelease = {
      tag: "v0.6.84-team.5",
      name: "DBX Team Edition v0.6.84-team.5",
      date: "2026-12-24",
      sections: [
        {
          type: "feat",
          title: "DBX Team Edition",
          items: [
            { title: "**Feature**: Fixed `route_gate.rs`", desc: "" },
            { title: "```bash", desc: "" },
            { title: "docker compose up -d", desc: "" },
            { title: "```", desc: "" },
          ],
        },
      ],
    };
    expect(resolveChangelogReleaseMarkdown(legacySplitRelease, true)).toBe("- **Feature**: Fixed `route_gate.rs`\n```bash\ndocker compose up -d\n```");
  });

  test("renders fenced code blocks and inline code with distinct classes and safe HTML escaping", () => {
    const html = renderChangelogMarkdownHtml(
      [
        "<!-- hidden mirror marker -->",
        "### Quick Start (`linux/amd64`)",
        "",
        "```bash",
        "helm upgrade --install dbx-team ./deploy/helm/dbx-team \\",
        "  -n dbx-team --create-namespace \\",
        "  --set mode=cluster",
        "```",
        "",
        "- Docs: [CHANGELOG](https://github.com/Tiath/dbx-team/blob/main/CHANGELOG.md) and [bad](javascript:alert(1))",
        "<script>alert(1)</script>",
      ].join("\n"),
    );

    expect(html).not.toContain("hidden mirror marker");
    expect(html).toContain('class="changelog-inline-code');
    expect(html).toContain('<pre class="changelog-code-block');
    expect(html).toContain('data-lang="bash"');
    expect(html).toContain("  -n dbx-team --create-namespace \\\n  --set mode=cluster");
    expect(html).not.toContain("<li>```bash");
    expect(html).toContain('href="https://github.com/Tiath/dbx-team/blob/main/CHANGELOG.md"');
    expect(html).not.toContain("javascript:alert");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  });
});
