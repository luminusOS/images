const MAX_DEPTH = 32;
const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function fail() {
  throw new SyntaxError("invalid JSON");
}

export function parseStrictJson(text) {
  if (typeof text !== "string") fail();
  let index = 0;

  const skipSpace = () => {
    while (" \t\n\r".includes(text[index] ?? "x")) index += 1;
  };

  const parseString = () => {
    let end = index + 1;
    while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
    if (end >= text.length) fail();
    const value = JSON.parse(text.slice(index, end + 1));
    if (LONE_SURROGATE.test(value)) fail();
    index = end + 1;
    return value;
  };

  const parseValue = (depth) => {
    if (depth > MAX_DEPTH) fail();
    skipSpace();
    const char = text[index];
    if (char === '"') return parseString();
    if (char === "{") {
      index += 1;
      const result = Object.create(null);
      skipSpace();
      if (text[index] === "}") {
        index += 1;
        return result;
      }
      for (;;) {
        skipSpace();
        if (text[index] !== '"') fail();
        const key = parseString();
        if (Object.hasOwn(result, key)) fail();
        skipSpace();
        if (text[index] !== ":") fail();
        index += 1;
        result[key] = parseValue(depth + 1);
        skipSpace();
        if (text[index] === ",") {
          index += 1;
          continue;
        }
        if (text[index] === "}") {
          index += 1;
          return result;
        }
        fail();
      }
    }
    if (char === "[") {
      index += 1;
      const result = [];
      skipSpace();
      if (text[index] === "]") {
        index += 1;
        return result;
      }
      for (;;) {
        result.push(parseValue(depth + 1));
        skipSpace();
        if (text[index] === ",") {
          index += 1;
          continue;
        }
        if (text[index] === "]") {
          index += 1;
          return result;
        }
        fail();
      }
    }
    for (const [literal, value] of [
      ["true", true],
      ["false", false],
      ["null", null],
    ]) {
      if (text.startsWith(literal, index)) {
        index += literal.length;
        return value;
      }
    }
    NUMBER.lastIndex = index;
    const match = NUMBER.exec(text);
    if (match === null) fail();
    const value = Number(match[0]);
    if (!Number.isFinite(value)) fail();
    index += match[0].length;
    return value;
  };

  const result = parseValue(0);
  skipSpace();
  if (index !== text.length) fail();
  return result;
}
