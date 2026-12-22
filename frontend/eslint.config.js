import js from "@eslint/js";
import hooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist", "src/api/schema.d.ts"] },
  js.configs.recommended,
  {
    files: ["**/*.{ts,tsx}"],
    extends: [...tseslint.configs.recommendedTypeChecked, hooks.configs.flat.recommended],
    languageOptions: { parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname } },
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          // Text from contracts, tools and people is shown as text, never as markup.
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML'], JSXAttribute[name.name='srcDoc']",
          message: "Untrusted text must not become markup.",
        },
        {
          selector: "JSXAttribute[name.name='style']",
          message: "Use a class; the page policy allows no inline style.",
        },
      ],
      "no-restricted-properties": [
        "error",
        { property: "innerHTML", message: "Untrusted text must not become markup." },
        { property: "outerHTML", message: "Untrusted text must not become markup." },
        { property: "insertAdjacentHTML", message: "Untrusted text must not become markup." },
        { object: "localStorage", property: "setItem", message: "The browser keeps no Sentinel data." },
        { object: "sessionStorage", property: "setItem", message: "The browser keeps no Sentinel data." },
      ],
      "@typescript-eslint/no-misused-promises": ["error", { checksVoidReturn: { attributes: false } }],
    },
  },
  {
    files: ["scripts/**/*.mjs", "*.js"],
    languageOptions: {
      globals: { console: "readonly", process: "readonly", URL: "readonly", document: "readonly", window: "readonly" },
    },
  },
);
