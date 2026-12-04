const slashComments = /\.(?:[cm]?js|jsx|[cm]?ts|tsx|cs|java|kt|kts|c|cc|cpp|cxx|h|hpp|mm?|swift|go|rs|dart|css|scss)$/i;
const hashComments = /\.py$/i;
const markup = /\.(?:html?|xhtml|xml|axaml|xaml|svg|vue|svelte|astro)$/i;

function withoutMarkupComments(text) {
  const visible = [];
  let start = 0;
  for (;;) {
    const comment = text.indexOf('<!--', start);
    if (comment < 0) { visible.push(text.slice(start)); break; }
    visible.push(text.slice(start, comment));
    const close = text.indexOf('-->', comment + 4);
    start = close < 0 ? text.length : close + 3;
    visible.push(text.slice(comment, start).replace(/[^\r\n]/g, ' '));
    if (close < 0) break;
  }
  return visible.join('');
}

export function sourceLines(text, path) {
  const lines = (markup.test(path) ? withoutMarkupComments(text) : text).split(/\r\n|\n|\r/);
  const slash = slashComments.test(path);
  const hash = hashComments.test(path);
  if (!slash && !hash) return lines;
  let quote = '';
  let verbatim = false;
  let block = false;
  return lines.map(line => {
    let start = block ? 0 : -1;
    let visible = '';
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      const next = line[i + 1];
      if (block) {
        if (ch === '*' && next === '/') { block = false; start = i + 2; i++; }
        continue;
      }
      if (quote) {
        if (ch === '\\' && !verbatim) { i++; continue; }
        if (ch === quote && next === quote && verbatim) { i++; continue; }
        if (ch === quote) { quote = ''; verbatim = false; }
        continue;
      }
      if (ch === '\\') { i++; continue; }
      if (hash && ch === '#') return line.slice(0, i);
      if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
        verbatim = ch === '"' && line[i - 1] === '@';
        continue;
      }
      if (slash && ch === '/' && (next === '/' || next === '*')) {
        visible += line.slice(start < 0 ? 0 : start, i);
        if (next === '/') return visible;
        visible += ' ';
        block = true;
        i++;
      }
    }
    if (quote && quote !== '`' && !verbatim && !line.endsWith('\\')) quote = '';
    return block ? visible : visible + line.slice(start < 0 ? 0 : start);
  });
}

export function* destinationBindings(lines, path) {
  if (!/\.(?:[cm]?[jt]s|[jt]sx)$/i.test(path)) return;
  const candidates = new Map();
  const declarations = new Set();
  for (const [index, line] of lines.entries()) {
    const bound = /^\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(["'])(https?:\/\/[^"'\s]+)\2\s*;?\s*$/.exec(line);
    for (const match of line.matchAll(/\b(?:const|let|var|class|function)\s+([A-Za-z_$][\w$]*)/g)) {
      if (declarations.has(match[1])) candidates.set(match[1], null);
      else {
        declarations.add(match[1]);
        if (bound?.[1] === match[1]) candidates.set(match[1], { line: index + 1, name: bound[1], url: bound[3] });
      }
    }
  }
  for (const [index, line] of lines.entries()) {
    for (const call of line.matchAll(/\b(fetch|sendBeacon|axios\.(?:get|post|put|patch))\(\s*([A-Za-z_$][\w$]*)\s*[,)]/g)) {
      const binding = candidates.get(call[2]);
      if (binding && binding.line < index + 1) yield { ...binding, call: call[1], callLine: index + 1 };
    }
  }
}
