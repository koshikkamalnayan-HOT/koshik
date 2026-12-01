import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const PROJECT_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  ".."
);

export async function resolve(specifier, context, nextResolve) {
  let targetSpecifier = specifier;

  if (specifier.startsWith("@/")) {
    targetSpecifier = pathToFileURL(
      path.join(PROJECT_ROOT, "src", specifier.slice(2))
    ).href;
  }

  if (
    (targetSpecifier.startsWith("./") ||
      targetSpecifier.startsWith("../") ||
      targetSpecifier.startsWith("file://")) &&
    !path.extname(targetSpecifier.split("?")[0])
  ) {
    const parentPath = context.parentURL
      ? path.dirname(fileURLToPath(context.parentURL))
      : PROJECT_ROOT;

    const basePath = targetSpecifier.startsWith("file://")
      ? fileURLToPath(targetSpecifier)
      : path.resolve(parentPath, targetSpecifier);

    for (const candidate of [
      `${basePath}.ts`,
      `${basePath}.tsx`,
      path.join(basePath, "index.ts"),
    ]) {
      if (fs.existsSync(candidate)) {
        return nextResolve(pathToFileURL(candidate).href, context);
      }
    }
  }

  return nextResolve(targetSpecifier, context);
}
