/**
 * A software name that renders as nothing.
 *
 * Some bundles carry a name made only of invisible characters. Apple's own
 * MediaRemoteUI.app and MediaRemoteUIService.app report CFBundleDisplayName as a
 * single U+200E (left-to-right mark), and they ship on every Mac — so the
 * fleet held one such row per machine. Printed as-is, the cell is blank and,
 * because the mark sorts before every letter, the blank rows fill the top of
 * the default All Installs list.
 *
 * `.trim()` does not help: U+200E is a format character, not whitespace. The
 * test strips format (Cf) and control (Cc) characters, then whitespace.
 */
const INVISIBLE = /[\p{Cf}\p{Cc}\s]/gu;

export function isBlankName(name: string | null | undefined): boolean {
  return !name || name.replace(INVISIBLE, "") === "";
}

/** Path's last segment, e.g. ".../MediaRemoteUI.app" → "MediaRemoteUI.app". */
function basename(p: string): string {
  const parts = p.replace(/\/+$/, "").split("/");
  return parts[parts.length - 1] || p;
}

/**
 * What to print for a software row. A visible name is returned unchanged.
 * A blank one falls back to the bundle identifier, then the install path's
 * last segment, then an explicit marker — never an empty cell, which reads as
 * "nothing here" rather than "something here we cannot name".
 */
export function displayName(item: {
  name: string;
  bundle_identifier?: string | null;
  installed_path?: string | null;
}): string {
  if (!isBlankName(item.name)) return item.name;
  if (item.bundle_identifier && !isBlankName(item.bundle_identifier)) return item.bundle_identifier;
  if (item.installed_path && !isBlankName(item.installed_path)) return basename(item.installed_path);
  return "(unnamed)";
}
