import { describe, expect, it } from "vitest";
import {
  daysUntil,
  expiryLevel,
  formatAgo,
  formatBytes,
  formatUptime,
  loadLevel,
  usageLevel,
  usedPercent,
} from "./format";

describe("usedPercent", () => {
  it("returns null for non-positive total and clamps to 0..100", () => {
    expect(usedPercent(0, 0)).toBeNull();
    expect(usedPercent(100, 120)).toBe(0);
    expect(usedPercent(100, -10)).toBe(100);
    expect(usedPercent(1000, 250)).toBe(75);
  });
});

describe("formatters", () => {
  it("formats bytes cleanly", () => {
    expect(formatBytes(0)).toBe("—");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024 * 1024 * 5)).toBe("5.0 MB");
    expect(formatBytes(100 * 1024 ** 3)).toBe("100 GB");
  });

  it("formats elapsed time and uptime", () => {
    const now = Date.parse("2026-12-14T12:00:00Z");
    expect(formatAgo(null, now)).toBe("never");
    expect(formatAgo("2026-12-14T11:59:45Z", now)).toBe("15s ago");
    expect(formatAgo("2026-12-14T11:45:00Z", now)).toBe("15m ago");
    expect(formatAgo("2026-12-14T09:00:00Z", now)).toBe("3h ago");
    expect(formatAgo("2026-12-12T12:00:00Z", now)).toBe("2d ago");

    expect(formatUptime(0)).toBe("—");
    expect(formatUptime(2700)).toBe("45m");
    expect(formatUptime(7 * 3600 + 12 * 60)).toBe("7h 12m");
    expect(formatUptime(12 * 86400 + 3 * 3600)).toBe("12d 3h");
  });

  it("computes levels and daysUntil", () => {
    expect(usageLevel(null)).toBe("ok");
    expect(usageLevel(74.9)).toBe("ok");
    expect(usageLevel(75)).toBe("warn");
    expect(usageLevel(90)).toBe("crit");

    expect(loadLevel(1.5, 2)).toBe("ok");
    expect(loadLevel(2, 2)).toBe("warn");
    expect(loadLevel(4, 2)).toBe("crit");

    const now = Date.parse("2026-12-14T12:00:00Z");
    expect(daysUntil("2026-12-16T11:00:00Z", now)).toBe(1);
    expect(expiryLevel(-1, 14, 3)).toBe("crit");
    expect(expiryLevel(10, 14, 3)).toBe("warn");
    expect(expiryLevel(30, 14, 3)).toBe("ok");
  });
});
