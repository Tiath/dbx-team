import { describe, expect, test } from "vitest";
import { changelogReleaseUrl, changelogWebsiteUrl, createLatestRequestGuard } from "../../apps/desktop/src/lib/app/changelog";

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
