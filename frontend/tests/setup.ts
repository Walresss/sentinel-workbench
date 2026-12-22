import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach } from "vitest";

beforeEach(() => {
  document.cookie = "sentinel_csrf=csrf-of-the-test";
});

afterEach(cleanup);
