// RFC 8785 over I-JSON. Use parseStrict before canonicalizing wire input:
// JSON.parse alone cannot report duplicate object members.
const maxDepth = 127;

function checkString(value: string): void {
  for (const char of value) {
    const cp = char.codePointAt(0)!;
    if (
      (cp >= 0xd800 && cp <= 0xdfff) ||
      (cp >= 0xfdd0 && cp <= 0xfdef) ||
      (cp & 0xffff) >= 0xfffe
    )
      throw new SyntaxError("invalid I-JSON string");
  }
}

// Compare an integer-valued binary64 number with its source decimal,
// independently of exponent notation. This also catches underflow to zero.
function decimal(raw: string): string {
  const [mantissa, exponent = "0"] = raw.replace(/^-/, "").split(/[eE]/);
  const digits = mantissa.replace(".", "").replace(/^0+/, "");
  if (!digits) return "0";
  let end = digits.length;
  while (digits[end - 1] === "0") end--;
  const fraction = mantissa.split(".")[1]?.length ?? 0;
  return (
    digits.slice(0, end) +
    "e" +
    (Number(exponent) + digits.length - end - fraction)
  );
}

export function parseStrict(source: string): unknown {
  const value: unknown = JSON.parse(source);
  // Grammar is already valid. Scan complete tokens so punctuation in
  // strings never acts as structure. Compare decoded names within each object.
  const objects: Set<string>[] = [];
  let depth = 0;
  for (const match of source.matchAll(
    /"(?:[^"\\]|\\.)*"|[{}\[\]]|-?[0-9][0-9.eE+-]*/g,
  )) {
    const raw = match[0];
    if (raw === "{" || raw === "[") {
      if (++depth > maxDepth) throw new SyntaxError("excessive JSON nesting");
      if (raw === "{") objects.push(new Set());
    } else if (raw === "}" || raw === "]") {
      depth--;
      if (raw === "}") objects.pop();
    } else if (raw.startsWith('"')) {
      const text: string = JSON.parse(raw);
      checkString(text);
      let next = match.index + raw.length;
      while (source.charCodeAt(next) <= 32) next++;
      if (source[next] === ":") {
        const keys = objects.at(-1)!;
        if (keys.has(text)) throw new SyntaxError("duplicate JSON member");
        keys.add(text);
      }
    } else {
      const n = Number(raw);
      if (
        !Number.isFinite(n) ||
        (Number.isInteger(n) && decimal(raw) !== decimal(String(n)))
      )
        throw new SyntaxError("invalid I-JSON number");
    }
  }
  return value;
}

function encode(value: unknown, depth: number): string {
  if (value === null || typeof value === "boolean")
    return JSON.stringify(value);
  if (typeof value === "string") {
    checkString(value);
    return JSON.stringify(value);
  }
  if (typeof value === "number" && Number.isFinite(value))
    return JSON.stringify(value);
  if (typeof value !== "object") throw new TypeError("non-JSON value");
  if (depth >= maxDepth) throw new TypeError("excessive JSON nesting");
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (let i = 0; i < value.length; i++) {
      if (!Object.hasOwn(value, i)) throw new TypeError("sparse array");
      items.push(encode(value[i], depth + 1));
    }
    return "[" + items.join(",") + "]";
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== null && proto !== Object.prototype)
    throw new TypeError("non-JSON object");
  // Emit members directly. JSON.stringify on a sorted object would reorder
  // array-index-like names numerically instead of by UTF-16 code units.
  const entries = Object.keys(value)
    .sort()
    .map((name) => {
      checkString(name);
      return (
        JSON.stringify(name) +
        ":" +
        encode((value as Record<string, unknown>)[name], depth + 1)
      );
    });
  return "{" + entries.join(",") + "}";
}

export function canonicalize(value: unknown): string {
  return encode(value, 0);
}
