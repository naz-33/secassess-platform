import fs from "node:fs";
import { expect, test } from "@playwright/test";

const RUN_LIVE_E2E = process.env.RUN_LIVE_E2E === "1";
const API_BASE = (process.env.E2E_API_URL || "http://localhost:8000/api/v1").replace(/\/$/, "");
const TARGET_URL = process.env.E2E_TARGET_URL || "http://juice-shop:3000";
const ASSESSOR_EMAIL = process.env.SEED_ASSESSOR_EMAIL || "assessor@secassess.local";
const ASSESSOR_PASSWORD = process.env.SEED_ASSESSOR_PASSWORD || "AssessorSecurePassword123!";

test.describe("Full Local-Lab Workflow Smoke Test", () => {
  test.skip(!RUN_LIVE_E2E, "Set RUN_LIVE_E2E=1 to run against the live Docker Compose stack.");

  test("executes full assessment lifecycle from login to DOCX report export", async ({
    page,
    request,
  }) => {
    const suffix = Date.now().toString(36);
    const targetName = `E2E Smoke Target ${suffix}`;
    const assessmentName = `E2E Smoke Assessment ${suffix}`;
    const outOfScopeUrl = `${TARGET_URL}/admin`;

    // 0. Verify live backend API health before driving the UI
    const healthResp = await request.get(`${API_BASE}/health`);
    expect(healthResp.ok()).toBeTruthy();
    const healthJson = await healthResp.json();
    expect(healthJson.status).toBe("ok");

    // 1. Auth: Sign in as seeded assessor
    await page.goto("/login");
    await page.getByPlaceholder("assessor@example.com").fill(ASSESSOR_EMAIL);
    await page.locator('input[type="password"]').fill(ASSESSOR_PASSWORD);
    await page.getByRole("button", { name: /sign in/i }).click();
    await expect(page).toHaveURL(/\/targets/, { timeout: 20_000 });

    // 2. Target & Scope: Create target with in-scope and out-of-scope rules
    await page.goto("/targets/new");
    await page.getByPlaceholder("e.g. Testbed Banking WebApp").fill(targetName);
    await page.getByPlaceholder(/http:\/\/localhost:8080/i).fill(TARGET_URL);
    await page
      .getByPlaceholder(/Authorized by Prof\. Smith/i)
      .fill("Authorized local Docker Compose E2E smoke test");
    await page.getByRole("button", { name: "Create Target" }).click();
    await expect(page).toHaveURL(/\/targets\/[0-9a-f-]+$/, { timeout: 15_000 });

    // Add explicit in-scope rules (URL + scan_net CIDR)
    await page.getByRole("button", { name: "Add Scope Rule" }).click();
    await page.getByPlaceholder(/192\.168\.1\.0\/24/i).fill(TARGET_URL);
    await page.getByLabel("In-Scope (Allowed)").check();
    await page.getByRole("button", { name: "Save Scope Rule" }).click();
    await expect(page.getByText("IN-SCOPE (Allowed)")).toBeVisible();

    await page.getByRole("button", { name: "Add Scope Rule" }).click();
    await page.getByPlaceholder(/192\.168\.1\.0\/24/i).fill("172.30.0.0/24");
    await page.getByLabel("In-Scope (Allowed)").check();
    await page.getByRole("button", { name: "Save Scope Rule" }).click();
    await expect(page.getByText("172.30.0.0/24")).toBeVisible();

    // Add explicit out-of-scope rule
    await page.getByRole("button", { name: "Add Scope Rule" }).click();
    await page.getByPlaceholder(/192\.168\.1\.0\/24/i).fill(outOfScopeUrl);
    await page.getByLabel("Out-of-Scope (Forbidden)").check();
    await page.getByRole("button", { name: "Save Scope Rule" }).click();
    await expect(page.getByText("OUT-OF-SCOPE (Forbidden)")).toBeVisible();

    // 3. Assessment & Scans
    await page.getByRole("button", { name: "Create Assessment Here" }).click();
    await expect(page).toHaveURL(/\/assessments\/new\?target_id=/);
    await page.getByPlaceholder("e.g. Q4 Web Security Review").fill(assessmentName);
    await page.getByRole("button", { name: "Create Assessment" }).click();
    await expect(page).toHaveURL(/\/assessments\/[0-9a-f-]+$/, { timeout: 15_000 });

    const assessmentUrl = page.url();
    const assessmentId = assessmentUrl.split("/assessments/")[1].split("?")[0];

    // Switch to Scans tab
    await page.goto(`/assessments/${assessmentId}?tab=scans`);
    const targetHostInput = page.getByLabel("Target Hostname / IP");
    await expect(targetHostInput).toBeVisible();

    // Verify out-of-scope scan is rejected with 403 in the UI
    await targetHostInput.fill(outOfScopeUrl);
    const dnsCheckbox = page.locator("label", { hasText: "DNS Record Resolution" }).locator('input[type="checkbox"]');
    if (await dnsCheckbox.isChecked()) {
      await dnsCheckbox.uncheck();
    }

    const [rejectedResp] = await Promise.all([
      page.waitForResponse(
        (resp) =>
          resp.url().includes(`/assessments/${assessmentId}/scans`) &&
          resp.request().method() === "POST"
      ),
      page.getByRole("button", { name: "Launch Reconnaissance" }).click(),
    ]);
    expect(rejectedResp.status()).toBe(403);
    await expect(page.getByText(/outside authorized scope|out of scope|scope/i).first()).toBeVisible();

    // Launch in-scope Reconnaissance (Nmap + DNS)
    await targetHostInput.fill(TARGET_URL);
    if (!(await dnsCheckbox.isChecked())) {
      await dnsCheckbox.check();
    }
    await page.getByRole("button", { name: "Launch Reconnaissance" }).click();

    // Wait for Nmap and DNS scans to complete
    await expect(async () => {
      const completedRows = await page.locator("tbody tr", { hasText: "completed" }).count();
      expect(completedRows).toBeGreaterThanOrEqual(2);
    }).toPass({ timeout: 90_000, intervals: [2000] });

    // Launch Web Assessment (curl checks; include ZAP only if healthy)
    const zapCheckbox = page
      .locator("label", { hasText: "Include OWASP ZAP Automated Scan" })
      .locator('input[type="checkbox"]');
    const zapHealthy = await request
      .get("http://localhost:8080/JSON/core/view/version/")
      .then((r) => r.ok())
      .catch(() => false);
    if (!zapHealthy && (await zapCheckbox.isChecked())) {
      await zapCheckbox.uncheck();
    }

    await page.getByRole("button", { name: "Launch Web Assessment" }).click();
    await expect(async () => {
      const completedRows = await page.locator("tbody tr", { hasText: "completed" }).count();
      expect(completedRows).toBeGreaterThanOrEqual(3);
    }).toPass({ timeout: 120_000, intervals: [2000] });

    // 4. Assets, Findings & Human Verification
    await page.goto(`/assessments/${assessmentId}?tab=assets`);
    await expect(page.locator("tbody tr").first()).toBeVisible({ timeout: 20_000 });

    await page.goto(`/assessments/${assessmentId}?tab=findings`);
    await expect(page.locator("tbody tr").first()).toBeVisible({ timeout: 20_000 });

    // Open first candidate finding
    await page.locator("tbody tr").first().getByRole("link", { name: /review/i }).click();
    await expect(page).toHaveURL(/\/assessments\/[0-9a-f-]+\/findings\/[0-9a-f-]+$/);

    // Verify evidence is attached (or confirm non-zero evidence count)
    await expect(page.getByText(/Supporting Evidence \([1-9]\d*\)/)).toBeVisible({
      timeout: 15_000,
    });

    // Mark Evidence Reviewed and submit Confirmed verification
    await page.locator("#evidence-reviewed").check();
    await page
      .locator("#verification-notes")
      .fill("Verified evidence during automated live-lab E2E smoke test.");
    await page.getByRole("button", { name: /Submit Verification/i }).click();
    await page.getByRole("button", { name: "Confirm Decision" }).click();
    await expect(page.getByText(/Record a New Decision/i)).toBeVisible({ timeout: 15_000 });

    // 5. Dashboard & Report Export
    await page.goto(`/assessments/${assessmentId}`);
    const confirmedCard = page.locator("div", { hasText: "Official vulnerabilities" }).first();
    await expect(confirmedCard).toContainText(/[1-9]\d*/);

    await page.goto(`/assessments/${assessmentId}?tab=reports`);
    await page.getByRole("button", { name: "Generate Report" }).click();

    // Wait for DOCX report compilation to complete
    const completedReportRow = page.locator("tbody tr", { hasText: "completed" }).first();
    await expect(completedReportRow).toBeVisible({ timeout: 60_000 });

    // Download and validate non-empty DOCX (ZIP magic bytes PK)
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      completedReportRow.getByRole("button", { name: /download/i }).click(),
    ]);
    expect(download.suggestedFilename().toLowerCase()).toMatch(/\.docx$/);
    const downloadedPath = await download.path();
    expect(downloadedPath).toBeTruthy();
    const bytes = fs.readFileSync(downloadedPath!);
    expect(bytes.length).toBeGreaterThan(100);
    expect(bytes.subarray(0, 2).toString("utf8")).toBe("PK");
  });
});
