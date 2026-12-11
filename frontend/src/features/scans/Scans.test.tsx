import React from "react";
import { describe, it, expect, beforeAll, afterAll, afterEach, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { ScanLauncher } from "./components/ScanLauncher";
import { ScansList } from "./components/ScansList";
import { CodeBlock } from "../../components/CodeBlock";
import { AuthProvider } from "../../auth";
import { ToastProvider } from "../../components/Toast";
import type { ScanCreate, ScanRead, WebAssessmentRequest } from "../../api/types";

let scanStateList: ScanRead[] = [];

const server = setupServer(
  http.get("/api/v1/auth/me", () => {
    return HttpResponse.json({
      id: "user-1",
      name: "Assessor",
      email: "assessor@test.com",
      role: "assessor",
      is_active: true,
      created_at: new Date().toISOString(),
    });
  }),
  http.get("/api/v1/assessments/assess-1/scans", () => {
    return HttpResponse.json(scanStateList);
  }),
  http.post("/api/v1/assessments/assess-1/scans", async ({ request }) => {
    const body = (await request.json()) as Partial<ScanCreate>;
    if (body.target && body.target.includes("evil.com")) {
      return HttpResponse.json(
        { detail: "Asset 'evil.com' is OUT OF SCOPE or unauthorized" },
        { status: 403 }
      );
    }
    const newScan: ScanRead = {
      id: `scan-new-${body.tool || "nmap"}`,
      assessment_id: "assess-1",
      tool: body.tool || "nmap",
      status: "pending",
      command: `${body.tool || "nmap"} ${body.target || "127.0.0.1"}`,
      started_at: null,
      finished_at: null,
      raw_output: null,
      error: null,
      created_at: new Date().toISOString(),
    };
    scanStateList = [newScan, ...scanStateList];
    return HttpResponse.json(newScan, { status: 202 });
  })
);

beforeAll(() => server.listen());
afterEach(() => {
  server.resetHandlers();
  sessionStorage.clear();
});
afterAll(() => server.close());

function renderWithProviders(ui: React.ReactElement) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  sessionStorage.setItem("secassess_auth_token", "fake-token");

  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <ToastProvider>
          <MemoryRouter>{ui}</MemoryRouter>
        </ToastProvider>
      </AuthProvider>
    </QueryClientProvider>
  );
}

describe("Scans Feature", () => {
  beforeEach(() => {
    scanStateList = [
      {
        id: "scan-completed-1",
        assessment_id: "assess-1",
        tool: "nmap",
        status: "completed",
        command: "nmap -sV -oX - -T3 127.0.0.1",
        started_at: new Date(Date.now() - 60000).toISOString(),
        finished_at: new Date().toISOString(),
        raw_output: "Starting Nmap 7.94\nNmap scan report for 127.0.0.1\nPORT 80/tcp OPEN http\n",
        error: null,
        created_at: new Date(Date.now() - 60000).toISOString(),
      },
      {
        id: "scan-rejected-2",
        assessment_id: "assess-1",
        tool: "dns",
        status: "rejected",
        command: "dig unauthorized.internal A",
        started_at: new Date().toISOString(),
        finished_at: new Date().toISOString(),
        raw_output: "",
        error: "Scope violation: Asset 'unauthorized.internal' is OUT OF SCOPE",
        created_at: new Date().toISOString(),
      },
    ];
  });

  it("renders scan list with completed and rejected statuses", async () => {
    renderWithProviders(<ScansList assessmentId="assess-1" />);

    expect(await screen.findByText("COMPLETED")).toBeInTheDocument();
    expect(screen.getByText("REJECTED: OUT OF SCOPE")).toBeInTheDocument();
    expect(
      screen.getByText(/Scope violation: Asset 'unauthorized.internal' is OUT OF SCOPE/i)
    ).toBeInTheDocument();
  });

  it("checks all recon tools by default and disables Launch Reconnaissance only when all are unchecked", async () => {
    renderWithProviders(<ScanLauncher assessmentId="assess-1" defaultTarget="127.0.0.1" />);

    const nmapCheckbox = await screen.findByLabelText(/Nmap Port & Service Scan/i);
    const dnsCheckbox = screen.getByLabelText(/DNS Record Resolution/i);
    const whatwebCheckbox = screen.getByLabelText(/WhatWeb Technology Fingerprinter/i);
    const sslscanCheckbox = screen.getByLabelText(/SSLScan TLS\/Cipher Inspector/i);
    const launchBtn = screen.getByRole("button", { name: /Launch Reconnaissance/i });

    expect(nmapCheckbox).toBeChecked();
    expect(dnsCheckbox).toBeChecked();
    expect(whatwebCheckbox).toBeChecked();
    expect(sslscanCheckbox).toBeChecked();
    expect(launchBtn).toBeEnabled();

    await userEvent.click(nmapCheckbox);
    await userEvent.click(whatwebCheckbox);
    await userEvent.click(sslscanCheckbox);
    expect(launchBtn).toBeEnabled();

    await userEvent.click(dnsCheckbox);
    expect(launchBtn).toBeDisabled();

    await userEvent.click(dnsCheckbox);
    expect(launchBtn).toBeEnabled();
  });

  it("executes Nmap then DNS sequentially with polling and resets state on completion", async () => {
    const dispatchedTools: string[] = [];
    const pollCounts: Record<string, number> = {};

    server.use(
      http.post("/api/v1/assessments/assess-1/scans", async ({ request }) => {
        const body = (await request.json()) as ScanCreate;
        // Verify sequential dispatch: DNS cannot start while Nmap is still active
        const activeInList = scanStateList.some(
          (scan) => scan.status === "pending" || scan.status === "running"
        );
        if (activeInList) {
          return HttpResponse.json({ detail: "Concurrent scan conflict" }, { status: 409 });
        }

        dispatchedTools.push(body.tool);
        const newScan: ScanRead = {
          id: `scan-${body.tool}`,
          assessment_id: "assess-1",
          tool: body.tool,
          status: "pending",
          command: `${body.tool} 127.0.0.1`,
          started_at: new Date().toISOString(),
          finished_at: null,
          raw_output: null,
          error: null,
          created_at: new Date().toISOString(),
        };
        scanStateList = [newScan, ...scanStateList];
        return HttpResponse.json(newScan, { status: 202 });
      }),
      http.get("/api/v1/assessments/assess-1/scans/:scanId", ({ params }) => {
        const scanId = String(params.scanId);
        pollCounts[scanId] = (pollCounts[scanId] || 0) + 1;
        const nextStatus = pollCounts[scanId] >= 2 ? "completed" : "running";
        scanStateList = scanStateList.map((scan) =>
          scan.id === scanId ? { ...scan, status: nextStatus } : scan
        );
        const found = scanStateList.find((scan) => scan.id === scanId);
        return HttpResponse.json(found);
      })
    );

    renderWithProviders(
      <div>
        <ScanLauncher assessmentId="assess-1" defaultTarget="127.0.0.1" pollIntervalMs={10} />
        <ScansList assessmentId="assess-1" />
      </div>
    );

    await userEvent.click(await screen.findByLabelText(/WhatWeb Technology Fingerprinter/i));
    await userEvent.click(screen.getByLabelText(/SSLScan TLS\/Cipher Inspector/i));

    const launchBtn = screen.getByRole("button", { name: /Launch Reconnaissance/i });
    await userEvent.click(launchBtn);

    await waitFor(() => {
      expect(dispatchedTools).toEqual(["nmap", "dns"]);
    });

    await waitFor(() => {
      expect(screen.getByText(/Reconnaissance sequence finished/i)).toBeInTheDocument();
      expect(launchBtn).toBeEnabled();
    });
  });

  it("proceeds to DNS when Nmap finishes with failed status and runs single tool when one unchecked", async () => {
    const dispatchedTools: string[] = [];

    server.use(
      http.post("/api/v1/assessments/assess-1/scans", async ({ request }) => {
        const body = (await request.json()) as ScanCreate;
        dispatchedTools.push(body.tool);
        const newScan: ScanRead = {
          id: `scan-${body.tool}`,
          assessment_id: "assess-1",
          tool: body.tool,
          status: "pending",
          command: `${body.tool} 127.0.0.1`,
          started_at: new Date().toISOString(),
          finished_at: null,
          raw_output: null,
          error: null,
          created_at: new Date().toISOString(),
        };
        scanStateList = [newScan, ...scanStateList];
        return HttpResponse.json(newScan, { status: 202 });
      }),
      http.get("/api/v1/assessments/assess-1/scans/:scanId", ({ params }) => {
        const scanId = String(params.scanId);
        const terminalStatus = scanId === "scan-nmap" ? "failed" : "completed";
        scanStateList = scanStateList.map((scan) =>
          scan.id === scanId
            ? {
                ...scan,
                status: terminalStatus,
                error: terminalStatus === "failed" ? "Nmap timed out" : null,
              }
            : scan
        );
        return HttpResponse.json(scanStateList.find((scan) => scan.id === scanId));
      })
    );

    renderWithProviders(
      <ScanLauncher assessmentId="assess-1" defaultTarget="127.0.0.1" pollIntervalMs={10} />
    );

    await userEvent.click(await screen.findByLabelText(/WhatWeb Technology Fingerprinter/i));
    await userEvent.click(screen.getByLabelText(/SSLScan TLS\/Cipher Inspector/i));

    const launchBtn = screen.getByRole("button", { name: /Launch Reconnaissance/i });
    await userEvent.click(launchBtn);

    await waitFor(() => {
      expect(dispatchedTools).toEqual(["nmap", "dns"]);
      expect(screen.getByText(/NMAP: FAILED/i)).toBeInTheDocument();
      expect(screen.getByText(/DNS: COMPLETED/i)).toBeInTheDocument();
      expect(launchBtn).toBeEnabled();
    });

    // Now test single-tool execution (DNS only)
    dispatchedTools.length = 0;
    await userEvent.click(screen.getByLabelText(/Nmap Port & Service Scan/i));
    await userEvent.click(launchBtn);

    await waitFor(() => {
      expect(dispatchedTools).toEqual(["dns"]);
    });
  });

  it("handles out-of-scope scan dispatch 403 clearly in UI and resets loading state", async () => {
    renderWithProviders(
      <div>
        <ScanLauncher assessmentId="assess-1" defaultTarget="127.0.0.1" pollIntervalMs={10} />
        <ScansList assessmentId="assess-1" />
      </div>
    );

    const targetInput = await screen.findByLabelText(/Target Hostname \/ IP/i);
    await userEvent.clear(targetInput);
    await userEvent.type(targetInput, "evil.com");

    const launchBtn = screen.getByRole("button", { name: /Launch Reconnaissance/i });
    await userEvent.click(launchBtn);

    await waitFor(() => {
      expect(screen.getByText("Scope Rejected (403)")).toBeInTheDocument();
      expect(
        screen.getAllByText(/Asset 'evil.com' is OUT OF SCOPE or unauthorized/i).length
      ).toBeGreaterThan(0);
      expect(launchBtn).toBeEnabled();
      expect(screen.queryByTestId("loading-spinner")).not.toBeInTheDocument();
    });
  });

  it("resets loading spinner and shows error when polling step fails", async () => {
    server.use(
      http.get("/api/v1/assessments/assess-1/scans/:scanId", () => {
        // Clear pending state in list to simulate server query error recovery check
        scanStateList = scanStateList.map((scan) =>
          scan.status === "pending" ? { ...scan, status: "failed", error: "Poll error" } : scan
        );
        return HttpResponse.json({ detail: "Scanner service error" }, { status: 500 });
      })
    );

    renderWithProviders(
      <ScanLauncher assessmentId="assess-1" defaultTarget="127.0.0.1" pollIntervalMs={10} />
    );

    await userEvent.click(await screen.findByLabelText(/WhatWeb Technology Fingerprinter/i));
    await userEvent.click(screen.getByLabelText(/SSLScan TLS\/Cipher Inspector/i));

    const launchBtn = screen.getByRole("button", { name: /Launch Reconnaissance/i });
    await userEvent.click(launchBtn);

    await waitFor(() => {
      expect(screen.getByText("Scan status polling failed")).toBeInTheDocument();
      expect(screen.queryByTestId("loading-spinner")).not.toBeInTheDocument();
      expect(launchBtn).toBeEnabled();
    });
  });

  it("Web Assessment card enforces >= 3 categories, defaults ZAP checked, and submits single POST", async () => {
    let submittedPayload: WebAssessmentRequest | null = null;

    server.use(
      http.post("/api/v1/assessments/assess-1/web-assessment", async ({ request }) => {
        submittedPayload = (await request.json()) as WebAssessmentRequest;
        const webScan: ScanRead = {
          id: "scan-web-1",
          assessment_id: "assess-1",
          tool: "curl",
          status: "completed",
          command: "curl web-assessment",
          started_at: new Date().toISOString(),
          finished_at: new Date().toISOString(),
          raw_output: "",
          error: null,
          created_at: new Date().toISOString(),
        };
        scanStateList = [webScan, ...scanStateList];
        return HttpResponse.json(webScan, { status: 202 });
      })
    );

    renderWithProviders(
      <ScanLauncher assessmentId="assess-1" defaultTarget="127.0.0.1" />
    );

    const zapCheckbox = await screen.findByLabelText(/Include OWASP ZAP Automated Scan/i);
    const webBtn = screen.getByRole("button", { name: /Launch Web Assessment/i });

    expect(zapCheckbox).toBeChecked();
    expect(webBtn).toBeEnabled();

    // Uncheck 2 categories -> only 2 selected (< 3) -> button disabled
    const headersCat = screen.getByLabelText(/Security configuration and HTTPS headers/i);
    const filesCat = screen.getByLabelText(/Exposed files and sensitive directories/i);
    await userEvent.click(headersCat);
    await userEvent.click(filesCat);

    expect(webBtn).toBeDisabled();
    expect(screen.getByText(/2\/4 selected \(min 3 required\)/i)).toBeInTheDocument();

    // Re-check 1 category -> 3 selected -> button enabled
    await userEvent.click(headersCat);
    expect(webBtn).toBeEnabled();

    await userEvent.click(webBtn);

    await waitFor(() => {
      expect(submittedPayload).not.toBeNull();
      expect(submittedPayload?.include_zap).toBe(true);
      expect(submittedPayload?.categories).toEqual([
        "information_disclosure",
        "session_management",
        "security_headers",
      ]);
      expect(screen.getByText("Web assessment queued")).toBeInTheDocument();
    });
  });

  it("resets Web Assessment button state when POST fails", async () => {
    server.use(
      http.post("/api/v1/assessments/assess-1/web-assessment", () => {
        return HttpResponse.json({ detail: "Another scan is currently active" }, { status: 409 });
      })
    );

    renderWithProviders(
      <ScanLauncher assessmentId="assess-1" defaultTarget="127.0.0.1" />
    );

    const webBtn = await screen.findByRole("button", { name: /Launch Web Assessment/i });
    await userEvent.click(webBtn);

    await waitFor(() => {
      expect(screen.getByText("Scan in progress (409)")).toBeInTheDocument();
      expect(webBtn).toBeEnabled();
      expect(screen.queryByTestId("loading-spinner")).not.toBeInTheDocument();
    });
  });

  it("untrusted content test: malicious payloads render as safe plain text", () => {
    const maliciousPayload =
      "<script>alert('xss')</script><img src='x' onerror='alert(2)'><style>body{display:none}</style>";

    const { container } = render(
      <CodeBlock content={maliciousPayload} filename="untrusted.txt" />
    );

    // Assert script or img elements were NOT injected into the DOM
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("style")).toBeNull();

    // Assert text is displayed safely as literal text node
    expect(screen.getByText(new RegExp("<script>alert\\('xss'\\)<\\/script>", "i"))).toBeInTheDocument();
  });

  it("supports selecting and launching whatweb and sslscan with custom options", async () => {
    const dispatchedPayloads: ScanCreate[] = [];

    server.use(
      http.post("/api/v1/assessments/assess-1/scans", async ({ request }) => {
        const body = (await request.json()) as ScanCreate;
        dispatchedPayloads.push(body);
        const newScan: ScanRead = {
          id: `scan-${body.tool}`,
          assessment_id: "assess-1",
          tool: body.tool,
          status: "completed",
          command: `${body.tool} ${body.target || "127.0.0.1"}`,
          started_at: new Date().toISOString(),
          finished_at: new Date().toISOString(),
          raw_output: `${body.tool} output`,
          error: null,
          created_at: new Date().toISOString(),
        };
        scanStateList = [newScan, ...scanStateList];
        return HttpResponse.json(newScan, { status: 202 });
      })
    );

    renderWithProviders(
      <ScanLauncher assessmentId="assess-1" defaultTarget="example.com" pollIntervalMs={10} />
    );

    await userEvent.click(await screen.findByLabelText(/Nmap Port & Service Scan/i));
    await userEvent.click(screen.getByLabelText(/DNS Record Resolution/i));

    await userEvent.click(screen.getByRole("button", { name: /Customize scan flags/i }));
    await userEvent.type(screen.getByLabelText(/TLS Port/i), "8443");
    await userEvent.click(screen.getByLabelText(/Show Signature Algorithms/i));

    const launchBtn = screen.getByRole("button", { name: /Launch Reconnaissance/i });
    await userEvent.click(launchBtn);

    await waitFor(() => {
      expect(dispatchedPayloads).toEqual([
        {
          tool: "whatweb",
          target: "example.com",
          options: { aggression: 1, follow_redirect: "same-site", max_threads: 1 },
        },
        {
          tool: "sslscan",
          target: "example.com",
          options: { port: 8443, show_sigs: true, no_fallback: false },
        },
      ]);
    });
  });
});
