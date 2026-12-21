import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { chromium } from "playwright";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const uiRoot = path.resolve(scriptDir, "..");
const artifactsDir = path.join(uiRoot, ".artifacts");
const distIndex = path.join(uiRoot, "dist", "index.html");
const port = Number(process.env.SCREENSHOT_PORT ?? 4179);
const baseUrl = process.env.SCREENSHOT_BASE_URL ?? `http://127.0.0.1:${port}`;

const viewports = [
  { width: 375, height: 812, name: "shell-375.png" },
  { width: 768, height: 1024, name: "shell-768.png" },
  { width: 1440, height: 900, name: "shell-1440.png" },
];

const usePreview = process.env.SCREENSHOT_MODE !== "dev" && existsSync(distIndex);
const viteBin = path.join(
  uiRoot,
  "node_modules",
  ".bin",
  process.platform === "win32" ? "vite.cmd" : "vite",
);

function startServer() {
  const args = usePreview
    ? ["preview", "--host", "127.0.0.1", "--port", String(port), "--strictPort"]
    : ["--host", "127.0.0.1", "--port", String(port), "--strictPort"];
  const child = spawn(viteBin, args, {
    cwd: uiRoot,
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, NO_COLOR: "1" },
  });
  let output = "";
  child.stdout?.on("data", (chunk) => {
    output += String(chunk);
  });
  child.stderr?.on("data", (chunk) => {
    output += String(chunk);
  });
  return { child, getOutput: () => output };
}

async function waitForServer(url, timeoutMs = 30_000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    try {
      const response = await fetch(url);
      if (response.ok) {
        return;
      }
    } catch {
      // Server not ready yet.
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

function pngDimensions(buffer) {
  const signature = "89504e470d0a1a0a";
  if (buffer.subarray(0, 8).toString("hex") !== signature) {
    throw new Error("Not a PNG file");
  }
  return {
    width: buffer.readUInt32BE(16),
    height: buffer.readUInt32BE(20),
  };
}

async function main() {
  await mkdir(artifactsDir, { recursive: true });
  const { child, getOutput } = startServer();
  const stopServer = () => {
    if (!child.killed) {
      child.kill("SIGTERM");
    }
  };
  process.on("exit", stopServer);
  process.on("SIGINT", () => {
    stopServer();
    process.exit(130);
  });

  let browser;
  try {
    await waitForServer(baseUrl);
    browser = await chromium.launch();
    for (const viewport of viewports) {
      const context = await browser.newContext({
        viewport: { width: viewport.width, height: viewport.height },
        deviceScaleFactor: 1,
        colorScheme: "dark",
        reducedMotion: "reduce",
      });
      const page = await context.newPage();
      const pageErrors = [];
      page.on("pageerror", (error) => pageErrors.push(error.message));
      await page.goto(baseUrl, { waitUntil: "domcontentloaded" });
      await page.getByTestId("top-bar").waitFor({ state: "visible" });
      await page.getByTestId("simulated-badge").waitFor({ state: "visible" });
      await page.getByRole("heading", { level: 1, name: "Dashboard" }).waitFor({
        state: "visible",
      });
      await page.waitForTimeout(300);

      const metrics = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
      }));
      if (metrics.scrollWidth > metrics.clientWidth + 1) {
        throw new Error(
          `Horizontal overflow at ${viewport.width}px: scrollWidth=${metrics.scrollWidth} clientWidth=${metrics.clientWidth}`,
        );
      }
      if (pageErrors.length > 0) {
        throw new Error(`Page errors at ${viewport.width}px: ${pageErrors.join("; ")}`);
      }

      const outputPath = path.join(artifactsDir, viewport.name);
      await page.screenshot({ path: outputPath, fullPage: false });
      const buffer = await readFile(outputPath);
      const dimensions = pngDimensions(buffer);
      if (dimensions.width !== viewport.width || dimensions.height !== viewport.height) {
        throw new Error(
          `Unexpected ${viewport.name} dimensions: ${dimensions.width}x${dimensions.height}, expected ${viewport.width}x${viewport.height}`,
        );
      }
      const size = (await stat(outputPath)).size;
      console.log(
        `${path.relative(uiRoot, outputPath)} — ${dimensions.width}x${dimensions.height}, ${size} bytes`,
      );
      await context.close();
    }
  } catch (error) {
    stopServer();
    const output = getOutput().trim();
    if (output) {
      console.error(output);
    }
    throw error;
  } finally {
    await browser?.close();
    stopServer();
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
