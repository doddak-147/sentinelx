import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import type { Report } from "../src/report";

test("reads computed sequence evidence and rejects an unrelated report", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "탐지 기록" })).toBeVisible();
  await page.getByRole("combobox", { name: "규칙" }).selectOption("SX-R09");
  const findings = page.getByRole("button", { name: /SX-R09/ });
  await expect(findings).toHaveCount(2);
  await expect(page.locator(".timeline").getByText("수집 순번 3")).toBeVisible();
  await findings.nth(1).click();
  await expect(page.locator(".timeline").getByText("수집 순번 12")).toBeVisible();
  await page.locator('input[type=file]').setInputFiles({
    name: "wrong.json", mimeType: "application/json", buffer: Buffer.from('{"data_class":"live"}'),
  });
  await expect(page.getByRole("alert")).toContainText("보고서 형식이 아닙니다");
  await expect(findings).toHaveCount(2);
  await page.locator('input[type=file]').setInputFiles("src/example.json");
  await expect(page.getByText("example.json", { exact: true })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("fits evidence and the rule table on a mobile viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "탐지 근거" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  await page.getByRole("link", { name: "규칙 상태" }).click();
  await expect(page.getByRole("table")).toBeVisible();
});

test("labels EVTX replay and rejects inconsistent graph provenance", async ({ page }) => {
  await page.goto("/");
  const baseline: Report = JSON.parse(readFileSync(new URL("../src/example.json", import.meta.url), "utf8"));
  const report = {
    ...baseline,
    data_class: "evtx-replay",
    graph: { ...baseline.graph, data_class: "evtx-replay" },
    rules: baseline.rules.map(rule => ({ ...rule, missing_event_types: ["network.connect"] })),
    source_health: [{
      sequence: 15, event_id: "synthetic-test-event", observed_at: "2026-12-07T00:00:00.0000000Z",
      status: "source-gap", reason: "bookmark-lost",
    }],
  };
  const upload = page.locator("input[type=file]");
  await upload.setInputFiles({
    name: "example-evtx.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(report)),
  });
  await expect(page.getByText("EVTX 기록 재생", { exact: true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "네트워크 연결", exact: true })).toHaveCount(2);
  await expect(page.getByText(/수집 공백 · 북마크 유실/)).toBeVisible();
  await upload.setInputFiles({
    name: "mismatch.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify({
      ...report, graph: baseline.graph,
    })),
  });
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByText("EVTX 기록 재생", { exact: true })).toBeVisible();
});
