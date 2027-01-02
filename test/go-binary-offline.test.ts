import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const src = fileURLToPath(new URL('../src/', import.meta.url));
const goBinaryDir = 'adapters/go-binary';
const blockedModule =
  /^(?:node:)?(?:http|https|http2|net|tls|dgram|dns|child_process|cluster|worker_threads|process)(?:\/|$)/;
const blockedNames = new Set(['require', 'fetch', 'XMLHttpRequest', 'WebSocket', 'process']);
const wholeFileReadOrWriteNames = new Set([
  'readFile',
  'readFileSync',
  'createReadStream',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
]);

function isRestrictedAccess(
  node: ts.PropertyAccessExpression | ts.ElementAccessExpression,
): boolean {
  const receiver = node.expression;
  if (
    ts.isIdentifier(receiver) &&
    ['globalThis', 'global', 'window', 'self'].includes(receiver.text)
  ) {
    return true;
  }
  const parent = node.parent;
  return (ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === node;
}

// Inspect syntax only. Never execute the source or resolve any import.
function offlineViolations(source: string): string[] {
  const file = ts.createSourceFile('input.ts', source, ts.ScriptTarget.Latest, true);
  const violations: string[] = [];
  function report(node: ts.Node): void {
    const { line } = file.getLineAndCharacterOfPosition(node.getStart(file));
    violations.push(`line ${line + 1}: ${node.getText(file)}`);
  }
  function visit(node: ts.Node): void {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      const spec = node.moduleSpecifier;
      if (spec && ts.isStringLiteralLike(spec) && blockedModule.test(spec.text)) report(spec);
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const spec = node.arguments[0];
      if (!spec || !ts.isStringLiteralLike(spec) || blockedModule.test(spec.text)) report(node);
    } else if (ts.isExternalModuleReference(node)) {
      report(node);
    } else if (ts.isIdentifier(node) && blockedNames.has(node.text)) {
      const parent = node.parent;
      if (
        (ts.isPropertyAssignment(parent) || ts.isPropertySignature(parent)) &&
        parent.name === node
      )
        return;
      if (
        ts.isPropertyAccessExpression(parent) &&
        parent.name === node &&
        !isRestrictedAccess(parent)
      )
        return;
      report(node);
    } else if (ts.isElementAccessExpression(node)) {
      const key = node.argumentExpression;
      if (ts.isStringLiteralLike(key) && blockedNames.has(key.text) && isRestrictedAccess(node))
        report(node);
    }
    ts.forEachChild(node, visit);
  }
  visit(file);
  return violations;
}

function goBinaryFiles(): string[] {
  const files: string[] = [];
  for (const name of readdirSync(path.join(src, goBinaryDir), {
    encoding: 'utf8',
    recursive: true,
  })) {
    if (name.endsWith('.ts')) files.push(path.join(goBinaryDir, name));
  }
  return files.sort();
}

// Whole-file reads/writes are forbidden in the binary parser; it must use the
// bounded random-access reader instead.
function wholeFileReadOrWriteViolations(source: string): string[] {
  const file = ts.createSourceFile('input.ts', source, ts.ScriptTarget.Latest, true);
  const violations: string[] = [];
  function report(node: ts.Node): void {
    const { line } = file.getLineAndCharacterOfPosition(node.getStart(file));
    violations.push(`line ${line + 1}: ${node.getText(file)}`);
  }
  function visit(node: ts.Node): void {
    if (ts.isIdentifier(node) && wholeFileReadOrWriteNames.has(node.text)) {
      report(node);
    }
    ts.forEachChild(node, visit);
  }
  visit(file);
  return violations;
}

describe('go-binary parser offline boundaries', () => {
  it('checks all go-binary parser source files', () => {
    const files = goBinaryFiles();
    for (const expected of [
      'buildinfo.ts',
      'containers.ts',
      'index.ts',
      'modinfo.ts',
      'parser.ts',
      'reader.ts',
      'types.ts',
    ]) {
      expect(files).toContain(path.join(goBinaryDir, expected));
    }
    for (const file of files) {
      const source = readFileSync(path.join(src, file), 'utf8');
      expect(offlineViolations(source), file).toEqual([]);
      expect(wholeFileReadOrWriteViolations(source), file).toEqual([]);
    }
  });

  it('checks the go-binary rule pack offline and pure boundaries', () => {
    const ruleFile = path.join(src, 'rules/packs/go-binary.ts');
    const source = readFileSync(ruleFile, 'utf8');
    expect(offlineViolations(source), ruleFile).toEqual([]);
    expect(wholeFileReadOrWriteViolations(source), ruleFile).toEqual([]);
    expect(source).not.toMatch(/from ['"]node:/);
  });

  it.each([
    "import 'node:http';",
    "export * from 'dns/promises';",
    "import tool = require('node:fs');",
    "import('node:child_process');",
    'import(`node:net`);',
    'import(moduleName);',
    "require('node:fs');",
    'process.cwd();',
    'globalThis.process;',
    "globalThis['process'];",
    'globalThis.fetch(url);',
    'fetch(url);',
    'new XMLHttpRequest();',
    'new WebSocket(url);',
  ])('reports %s', (source) => {
    expect(offlineViolations(source)).toHaveLength(1);
  });

  it('permits local modules, comments and descriptive strings', () => {
    expect(
      offlineViolations(
        [
          "import { open } from 'node:fs/promises';",
          "import('./model.js');",
          '// process.cwd()',
          "const note = 'The process can fetch files.';",
          "const config = { process: 'worker', fetch: false };",
          "const label = config.process || config['fetch'];",
        ].join('\n'),
      ),
    ).toEqual([]);
  });

  it('reports whole-file reads and writes in parser files', () => {
    for (const source of [
      "import { readFile } from 'node:fs/promises';",
      "import { readFileSync } from 'node:fs';",
      "import { writeFileSync } from 'node:fs';",
      'createReadStream(path);',
      'appendFile(path, data);',
    ]) {
      expect(wholeFileReadOrWriteViolations(source)).toHaveLength(1);
    }
  });
});
