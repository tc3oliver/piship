import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { expectedOneOf } from "./suggest.js";
import {
  ManifestError,
  migrateManifestSource,
  nearestField,
  readManifest,
} from "./index.js";

const directory = mkdtempSync(join(tmpdir(), "piship-diagnostics-"));
afterAll(() => rmSync(directory, { recursive: true, force: true }));
let counter = 0;
function manifest(text: string): string {
  counter += 1;
  const path = join(directory, `piship-${counter}.yaml`);
  writeFileSync(path, text);
  return path;
}
function failure(path: string): ManifestError {
  try {
    readManifest(path);
  } catch (error) {
    expect(error).toBeInstanceOf(ManifestError);
    return error as ManifestError;
  }
  throw new Error("expected the manifest to be rejected");
}

const valid = `schema: piship/v1alpha1
app:
  id: mypi
  name: My Pi
  command: mypi
  version: 1.0.0
runtime:
  pi: "1.11.0"
deployment:
  mode: personal
`;

describe("manifest diagnostics", () => {
  it("names the line and column of a bad field", () => {
    const error = failure(manifest(valid.replace("mode: personal", "mode: x")));
    expect(error.message).toContain(
      "invalid field at deployment.mode (line 10, column 9)",
    );
  });

  it.each([
    ["id", "con"],
    ["id", "nul"],
    ["command", "com1"],
    ["command", "lpt9"],
    ["id", "a".repeat(65)],
  ])(
    "refuses app.%s %s: Windows device names and long names",
    (field, value) => {
      const text = valid
        .replace("id: mypi", field === "id" ? `id: ${value}` : "id: mypi")
        .replace(
          "command: mypi",
          field === "command" ? `command: ${value}` : "command: mypi",
        );
      const error = failure(manifest(text));
      expect(error.message).toContain(`app.${field}`);
      expect(error.message).toMatch(/reserved device name|at most 64/);
    },
  );

  it("accepts a 64-character id and the names that merely start like a device", () => {
    for (const id of ["a".repeat(64), "console", "nullable", "com10", "lpt"])
      expect(() =>
        readManifest(manifest(valid.replaceAll("mypi", id))),
      ).not.toThrow();
  });

  it("refuses an alias that refers to itself instead of overflowing the stack", () => {
    const error = failure(manifest("a: &a [*a]\n"));
    expect(error.message).toContain("refers to a node that contains it");
    expect(error.message).not.toContain("call stack");
  });

  it.skipIf(process.platform === "win32")(
    "refuses a device as a manifest instead of reading it",
    () => {
      expect(() => readManifest("/dev/null")).toThrow(/Not a regular file/);
    },
  );

  it("suggests the nearest allowed value for a mistyped one", () => {
    const error = failure(
      manifest(valid.replace("mode: personal", "mode: personnal")),
    );
    expect(error.message).toContain(
      "Expected personal; did you mean personal?",
    );
    expect(expectedOneOf("alow", ["allow", "ask", "deny"])).toBe(
      "Expected allow, ask, deny; did you mean allow?",
    );
    expect(expectedOneOf("never", ["allow", "ask", "deny"])).toBe(
      "Expected allow, ask, deny",
    );
    expect(expectedOneOf(3, ["allow", "ask", "deny"])).toBe(
      "Expected allow, ask, deny",
    );
  });

  it("shows an unknown field at its name and suggests the nearest field", () => {
    const error = failure(
      manifest(valid.replace("  command: mypi", "  commmand: mypi")),
    );
    expect(error.message).toContain("app.commmand (line 5, column 3)");
    expect(error.message).toContain(
      "Unknown field commmand; did you mean command?",
    );
  });

  it("says a required field is missing rather than invalid", () => {
    const absent = failure(manifest(valid.replace("  id: mypi\n", "")));
    expect(absent.kind).toBe("invalid field");
    expect(absent.message).toBe(
      "invalid field at app.id (line 2, column 1): Missing required field in app; expected a non-empty string",
    );
    const renamed = failure(
      manifest(valid.replace("name: My Pi", "nmae: My Pi")),
    );
    expect(renamed.message).toContain("Unknown field nmae; did you mean name?");
    expect(renamed.message).toContain(
      "app.name (line 2, column 1): Missing required field in app",
    );
    const empty = failure(manifest(valid.replace("id: mypi", 'id: ""')));
    expect(empty.message).toBe(
      "invalid field at app.id (line 3, column 7): Expected a non-empty string",
    );
  });

  it("lists the allowed fields when nothing is near", () => {
    const error = failure(manifest(`${valid}colour: red\n`));
    expect(error.message).toContain("manifest.colour (line 11, column 1)");
    expect(error.message).toContain("the fields allowed here are schema, app");
  });

  it("suggests quoting an unquoted number where text is expected", () => {
    const error = failure(manifest(valid.replace("1.0.0", "1.0")));
    expect(error.message).toContain("app.version (line 6, column 12)");
    expect(error.message).toContain('so quote it: "1.0"');
  });

  it("names the current schema when a later one is written", () => {
    const error = failure(
      manifest(valid.replace("piship/v1alpha1", "piship/v2")),
    );
    expect(error.kind).toBe("schema mismatch");
    expect(error.message).toContain(
      "Unsupported schema piship/v2; the current schema is piship/v1, so write schema: piship/v1",
    );
    expect(error.message).toContain("(line 1, column 9)");
  });

  it("reports every problem it can find in one pass", () => {
    const error = failure(
      manifest(`schema: piship/v1alpha1
app:
  id: My_Pi
  name: My Pi
  commmand: mypi
  version: 1.0
runtime:
  pi: latest
deployment:
  mode: personal
extra: true
`),
    );
    expect(error.errors.map((item) => item.field).sort()).toEqual([
      "app.command",
      "app.commmand",
      "app.id",
      "app.version",
      "manifest.extra",
      "runtime.pi",
    ]);
    expect(error.message).toContain("Manifest has 6 problems");
    expect(error.errors.every((item) => item.position !== undefined)).toBe(
      true,
    );
    // A required field that is not there is shown at its section.
    const missing = failure(manifest(valid.replace("  command: mypi\n", "")));
    expect(missing.errors.map((item) => item.field)).toEqual(["app.command"]);
    expect(missing.message).toContain("app.command (line 2, column 1)");
  });

  it("shows a section missing from the top level at the start of the file", () => {
    const error = failure(
      manifest(valid.replace("piship/v1alpha1", "piship/v1alpha4")),
    );
    expect(error.message).toContain("updates (line 1, column 1)");
  });
  it("reports every YAML syntax error with its position", () => {
    const error = failure(manifest("app: [\nschema: x\n  bad: : :\n"));
    expect(error.kind).toBe("YAML parse failure");
    expect(error.errors.length).toBeGreaterThan(0);
    expect(error.errors.every((item) => item.position !== undefined)).toBe(
      true,
    );
  });

  it("shows a binary file's YAML errors as a few short snippets, not its content", () => {
    const line = `\u001b[31m${"\u0000x: : [".repeat(200)}`;
    const error = failure(manifest(`${line}\n`.repeat(100)));
    expect(error.kind).toBe("YAML parse failure");
    expect(error.errors.length).toBe(11);
    expect(error.message).toMatch(/\d+ more YAML errors not shown/);
    expect(error.message).not.toContain("\u0000");
    expect(error.message).not.toContain("\u001b");
    expect(error.message.length).toBeLessThan(6000);
  });

  it("names a key repeated in one mapping and says to merge the blocks", () => {
    const error = failure(
      manifest(`${valid}updates:\n  channel: stable\nupdates:\n  trust: {}\n`),
    );
    expect(error.kind).toBe("YAML parse failure");
    expect(error.message).toContain(
      "updates: appears twice in the same mapping (again at line 13); merge the two updates: blocks into one",
    );
    expect(error.errors[0]?.position?.line).toBe(13);
  });

  it("names the over-indented line once, in plain words", () => {
    const error = failure(manifest(valid.replace("  name:", "    name:")));
    expect(error.errors).toHaveLength(1);
    expect(error.message).toContain(
      "A line after line 3 is indented further than line 3",
    );
    expect(error.errors[0]?.position?.line).toBe(3);
  });

  it("reports only the tab when a tab indents a line", () => {
    const error = failure(manifest(valid.replace("  name:", "\tname:")));
    expect(error.errors).toHaveLength(1);
    expect(error.message).toContain("Tabs are not allowed as indentation");
  });

  it("does not call a misspelled section missing", () => {
    const error = failure(manifest(valid.replace("deployment:", "deploymnt:")));
    expect(error.message).toBe(
      "invalid field at manifest.deploymnt (line 9, column 1): Unknown field deploymnt; did you mean deployment?",
    );
  });

  it("says merge keys are not supported, at the << key", () => {
    const error = failure(
      manifest(
        valid
          .replace("app:", "base: &app\n  id: mypi\napp:")
          .replace("  id: mypi\n  name", "  <<: *app\n  name"),
      ),
    );
    expect(error.message).toContain(
      "app.<< (line 5, column 3): Unknown field <<; YAML merge keys are not supported",
    );
  });

  it("says a YAML 1.1 yes is text and to write true", () => {
    const example = readFileSync(
      new URL("../../../examples/personal/piship.yaml", import.meta.url),
      "utf8",
    );
    const error = failure(
      manifest(example.replace("required: false", "required: yes")),
    );
    expect(error.message).toMatch(
      /^invalid field at sandbox\.required \(line \d+, column \d+\): Expected true or false; YAML 1\.2 reads yes as text, so write true$/,
    );
  });

  it("locates the problems of a manifest being migrated", () => {
    expect(() =>
      migrateManifestSource(valid.replace("mode: personal", "mode: x")),
    ).toThrow("deployment.mode (line 10, column 9)");
  });

  it("suggests only a near field", () => {
    expect(nearestField("commmand", ["command", "name"])).toBe("command");
    expect(nearestField("nme", ["name", "id"])).toBe("name");
    expect(nearestField("zzzzzz", ["command", "name"])).toBeUndefined();
    // Names of up to three characters allow one edit: two match anything.
    expect(nearestField("abc", ["xyc"])).toBeUndefined();
  });

  it("reports every unknown field of a nested section, with suggestions", () => {
    const error = failure(
      manifest(`${valid.replace("piship/v1alpha1", "piship/v1alpha2")}identity:
  mode: none
credential:
  provider: pi-native
inference:
  provider: pi-native
  basUrl: https://example.com
  apii: x
`),
    );
    const messages = error.errors.map((item) => item.message).join("\n");
    expect(messages).toContain("inference.basUrl");
    expect(messages).toContain("inference.apii");
    expect(messages).toContain("did you mean baseUrl?");
  });
});
