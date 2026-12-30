/**
 * Native language scanners (Swift, Kotlin, C#, Go, Rust) for `lang-symbols.mjs`.
 */

import { extractGoImports } from '../kernel/lexer.mjs';
import {
  CONTINUATION_NEXT,
  CONTINUATION_PREV,
  MODIFIER_WORDS,
  findMatchingDelim,
  findPrevLineModifiers,
  hashTokenSlice,
  isExportedIdent,
  isSwiftComputedVar,
  lastTypeSegment,
  measureTokenRangeMetrics,
  readDottedIdent,
  readRustPath,
  skipAttributes,
  skipGenericArgs,
} from './lang-symbols-lex.mjs';

export function scanSwift(tokens, imports, symbols, types, fields, coveredSpans, topContainerInfo) {
  const n = tokens.length;
  const parseScope = (start, end, ownerType, depth) => {
    let i = start;
    while (i < end) {
      const tok = tokens[i];
      if (tok.normVal === 'import') {
        let j = i + 1;
        if (['typealias', 'struct', 'class', 'enum', 'protocol', 'let', 'var', 'func'].includes(tokens[j]?.normVal)) j++;
        const id = readDottedIdent(tokens, j);
        if (id.value) imports.push(id.value);
        i = Math.max(i + 1, id.next);
        continue;
      }
      if (depth === 0 && tok.normVal === 'extension') {
        let j = skipGenericArgs(tokens, i + 1);
        const tId = readDottedIdent(tokens, j);
        j = skipGenericArgs(tokens, tId.next);
        while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') j++;
        if (tokens[j]?.normVal === '{') {
          const close = findMatchingDelim(tokens, j, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          const targetName = lastTypeSegment(tId.value);
          types.push({ name: targetName, isExtension: true, extendsOrImplements: [] });
          const beforeCount = symbols.length;
          parseScope(j + 1, close, targetName, depth + 1);
          // Cover only child method/type spans so non-method changes (e.g. computed vars) stay in topLevelRemainderHash.
          for (let k = beforeCount; k < symbols.length; k++) {
            if (symbols[k]._parent === targetName && depth === 0) {
              coveredSpans.push({ start: symbols[k]._startTok, end: symbols[k]._endTok, name: symbols[k].qualifiedName });
            }
          }
          i = close + 1;
          continue;
        }
      }
      if (
        ['class', 'struct', 'enum', 'actor', 'protocol'].includes(tok.normVal)
        && tokens[i - 1]?.normVal !== 'import'
        && tokens[i - 1]?.normVal !== '.'
        && !(tok.normVal === 'class' && ['func', 'var', 'let', 'subscript', 'init'].includes(tokens[i + 1]?.normVal))
      ) {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        let j = i + 1;
        if (tokens[j]?.type === 'ident') {
          const typeName = tokens[j].val;
          const qualified = ownerType ? `${ownerType}.${typeName}` : typeName;
          j = skipGenericArgs(tokens, j + 1);
          const supers = [];
          if (tokens[j]?.normVal === ':') {
            j++;
            while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== 'where') {
              if (tokens[j].type === 'ident') {
                const sId = readDottedIdent(tokens, j);
                supers.push(lastTypeSegment(sId.value));
                j = skipGenericArgs(tokens, sId.next);
              } else j++;
            }
          }
          while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') j++;
          if (tokens[j]?.normVal === '{') {
            const close = findMatchingDelim(tokens, j, '{', '}');
            if (close === -1) { topContainerInfo.fallback = true; return; }
            const beforeCount = symbols.length;
            parseScope(j + 1, close, qualified, depth + 1);
            const childSpans = [];
            for (let k = beforeCount; k < symbols.length; k++) {
              if (symbols[k]._parent === qualified) {
                childSpans.push({ start: symbols[k]._startTok, end: symbols[k]._endTok, name: symbols[k].qualifiedName });
              }
            }
            const bodyHash = hashTokenSlice(tokens, declStart, close + 1, childSpans);
            const isPub = !mods.has('private') && !mods.has('fileprivate');
            types.push({ name: typeName, qualifiedName: qualified, isExtension: false, extendsOrImplements: supers });
            symbols.push({
              name: typeName,
              qualifiedName: qualified,
              kind: tok.normVal,
              bodyHash,
              startLine: tok.line,
              endLine: tokens[close].line,
              exported: isPub,
              receiver: ownerType,
              statementCount: 0,
              cyclomatic: 1,
              _parent: ownerType,
              _startTok: declStart,
              _endTok: close + 1,
            });
            if (depth === 0) coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
            i = close + 1;
            continue;
          }
        }
      }
      if ((tok.normVal === 'func' || tok.normVal === 'init' || tok.normVal === 'subscript') && tokens[i - 1]?.normVal !== 'import' && tokens[i - 1]?.normVal !== '.') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        let name = tok.normVal;
        let j = i + 1;
        if (tok.normVal === 'func') {
          if (tokens[j]?.type === 'ident') { name = tokens[j].val; j++; }
          else { i++; continue; }
        }
        j = skipGenericArgs(tokens, j);
        if (tokens[j]?.normVal === '?') j++;
        if (tokens[j]?.normVal === '(') {
          const pClose = findMatchingDelim(tokens, j, '(', ')');
          if (pClose !== -1) j = pClose + 1;
        }
        let bodyOpen = -1;
        while (j < end) {
          const v = tokens[j].normVal;
          if (v === '{') { bodyOpen = j; break; }
          if (v === ';' || (tokens[j].newlineBefore && !CONTINUATION_PREV.has(tokens[j - 1]?.normVal) && !CONTINUATION_NEXT.has(v) && v !== 'where' && v !== 'throws' && v !== 'rethrows' && v !== 'async')) break;
          j++;
        }
        if (bodyOpen !== -1) {
          const bodyClose = findMatchingDelim(tokens, bodyOpen, '{', '}');
          if (bodyClose === -1) { topContainerInfo.fallback = true; return; }
          const qualified = ownerType ? `${ownerType}.${name}` : name;
          const metrics = measureTokenRangeMetrics(tokens, bodyOpen + 1, bodyClose, 'swift');
          const isPub = !mods.has('private') && !mods.has('fileprivate');
          symbols.push({
            name,
            qualifiedName: qualified,
            kind: ownerType ? 'method' : 'function',
            bodyHash: hashTokenSlice(tokens, declStart, bodyClose + 1),
            startLine: tok.line,
            endLine: tokens[bodyClose].line,
            exported: isPub,
            receiver: ownerType,
            statementCount: metrics.statementCount,
            cyclomatic: metrics.cyclomatic,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: bodyClose + 1,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: bodyClose + 1, name: qualified });
          i = bodyClose + 1;
          continue;
        }
      }
      if (tok.normVal === 'var' && depth >= 1 && tokens[i + 1]?.type === 'ident') {
        const mods = findPrevLineModifiers(tokens, i);
        const fieldName = tokens[i + 1].val;
        let j = i + 2;
        let isComputed = false;
        while (j < end) {
          const v = tokens[j].normVal;
          if (v === '=') break;
          if (v === '{') {
            const close = findMatchingDelim(tokens, j, '{', '}');
            if (close !== -1) isComputed = isSwiftComputedVar(tokens, j, close);
            break;
          }
          if (v === ';' || (tokens[j].newlineBefore && !CONTINUATION_PREV.has(tokens[j - 1]?.normVal))) break;
          j++;
        }
        if (!isComputed && !mods.has('static')) {
          fields.push({ name: fieldName, owner: ownerType, mutable: true, line: tok.line });
        }
      }
      if (tok.normVal === '{') {
        const close = findMatchingDelim(tokens, i, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        i = close + 1;
        continue;
      }
      i++;
    }
  };
  parseScope(0, n, null, 0);
}

export function scanKotlin(tokens, imports, symbols, types, fields, coveredSpans, topContainerInfo, meta) {
  const n = tokens.length;
  const parseScope = (start, end, ownerType, depth) => {
    let i = start;
    while (i < end) {
      const tok = tokens[i];
      if (depth === 0 && tok.normVal === 'package') {
        const pId = readDottedIdent(tokens, i + 1);
        if (pId.value) meta.namespace = pId.value;
        i = Math.max(i + 1, pId.next);
        continue;
      }
      if (tok.normVal === 'import') {
        const id = readDottedIdent(tokens, i + 1);
        if (id.value) imports.push(id.value);
        i = Math.max(i + 1, id.next);
        continue;
      }
      if (['class', 'object', 'interface'].includes(tok.normVal) && tokens[i - 1]?.normVal !== '.' && tokens[i - 1]?.normVal !== '::') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        if (tokens[i + 1]?.type === 'ident') {
          const typeName = tokens[i + 1].val;
          const qualified = ownerType ? `${ownerType}.${typeName}` : typeName;
          let j = skipGenericArgs(tokens, i + 2);
          // Skip optional annotations, visibility modifiers, and explicit `constructor` keyword.
          j = skipAttributes(tokens, j, 'kotlin');
          while (j < end && ['public', 'internal', 'protected', 'private'].includes(tokens[j]?.normVal)) j++;
          if (tokens[j]?.normVal === 'constructor') j++;
          // Primary constructor params can declare `var` mutable fields!
          if (tokens[j]?.normVal === '(') {
            const pClose = findMatchingDelim(tokens, j, '(', ')');
            if (pClose !== -1) {
              for (let k = j + 1; k < pClose; k++) {
                if (tokens[k].normVal === 'var' && tokens[k + 1]?.type === 'ident') {
                  fields.push({ name: tokens[k + 1].val, owner: qualified, mutable: true, line: tokens[k].line });
                }
              }
              j = pClose + 1;
            }
          }
          const supers = [];
          if (tokens[j]?.normVal === ':') {
            j++;
            while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') {
              if (tokens[j].normVal === '(') {
                const pClose = findMatchingDelim(tokens, j, '(', ')');
                if (pClose !== -1) { j = pClose + 1; continue; }
              }
              if (tokens[j].type === 'ident' && (!tokens[j].newlineBefore || tokens[j - 1]?.normVal === ':' || tokens[j - 1]?.normVal === ',')) {
                const sId = readDottedIdent(tokens, j);
                supers.push(lastTypeSegment(sId.value));
                j = skipGenericArgs(tokens, sId.next);
              } else if (tokens[j].newlineBefore && tokens[j - 1]?.normVal !== ',' && tokens[j - 1]?.normVal !== ':') {
                break;
              } else {
                j++;
              }
            }
          }
          types.push({ name: typeName, qualifiedName: qualified, isExtension: false, extendsOrImplements: supers });
          if (tokens[j]?.normVal === '{') {
            const close = findMatchingDelim(tokens, j, '{', '}');
            if (close === -1) { topContainerInfo.fallback = true; return; }
            const beforeCount = symbols.length;
            parseScope(j + 1, close, qualified, depth + 1);
            const childSpans = [];
            for (let k = beforeCount; k < symbols.length; k++) {
              if (symbols[k]._parent === qualified) {
                childSpans.push({ start: symbols[k]._startTok, end: symbols[k]._endTok, name: symbols[k].qualifiedName });
              }
            }
            symbols.push({
              name: typeName,
              qualifiedName: qualified,
              kind: tok.normVal,
              bodyHash: hashTokenSlice(tokens, declStart, close + 1, childSpans),
              startLine: tok.line,
              endLine: tokens[close].line,
              exported: !mods.has('private'),
              receiver: ownerType,
              statementCount: 0,
              cyclomatic: 1,
              _parent: ownerType,
              _startTok: declStart,
              _endTok: close + 1,
            });
            if (depth === 0) coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
            i = close + 1;
            continue;
          }
          symbols.push({
            name: typeName,
            qualifiedName: qualified,
            kind: tok.normVal,
            bodyHash: hashTokenSlice(tokens, declStart, j),
            startLine: tok.line,
            endLine: tokens[Math.max(declStart, j - 1)].line,
            exported: !mods.has('private'),
            receiver: ownerType,
            statementCount: 0,
            cyclomatic: 1,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: j,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: j, name: qualified });
          i = j;
          continue;
        }
      }
      if (tok.normVal === 'fun') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        let j = skipGenericArgs(tokens, i + 1);
        let receiver = ownerType;
        const firstId = readDottedIdent(tokens, j);
        if (!firstId.value) { i++; continue; }
        let name = firstId.value;
        j = skipGenericArgs(tokens, firstId.next);
        // Handle `fun Receiver<T>.method(...)` extension functions!
        if (tokens[j]?.normVal === '.' && tokens[j + 1]?.type === 'ident') {
          receiver = lastTypeSegment(firstId.value);
          name = tokens[j + 1].val;
          j = j + 2;
          types.push({ name: receiver, isExtension: true, extendsOrImplements: [] });
        } else if (firstId.value.includes('.')) {
          const idx = firstId.value.lastIndexOf('.');
          receiver = lastTypeSegment(firstId.value.slice(0, idx));
          name = firstId.value.slice(idx + 1);
          types.push({ name: receiver, isExtension: true, extendsOrImplements: [] });
        }
        j = skipGenericArgs(tokens, j);
        if (tokens[j]?.normVal === '(') {
          const pClose = findMatchingDelim(tokens, j, '(', ')');
          if (pClose !== -1) j = pClose + 1;
        }
        let bodyOpen = -1;
        let exprEq = -1;
        while (j < end) {
          const v = tokens[j].normVal;
          if (v === '{') { bodyOpen = j; break; }
          if (v === '=') { exprEq = j; break; }
          if (v === ';' || (tokens[j].newlineBefore && !CONTINUATION_PREV.has(tokens[j - 1]?.normVal))) break;
          j++;
        }
        const qualified = receiver ? `${receiver}.${name}` : name;
        if (bodyOpen !== -1) {
          const bodyClose = findMatchingDelim(tokens, bodyOpen, '{', '}');
          if (bodyClose === -1) { topContainerInfo.fallback = true; return; }
          const metrics = measureTokenRangeMetrics(tokens, bodyOpen + 1, bodyClose, 'kotlin');
          symbols.push({
            name,
            qualifiedName: qualified,
            kind: receiver ? 'method' : 'function',
            bodyHash: hashTokenSlice(tokens, declStart, bodyClose + 1),
            startLine: tok.line,
            endLine: tokens[bodyClose].line,
            exported: !mods.has('private'),
            receiver,
            statementCount: metrics.statementCount,
            cyclomatic: metrics.cyclomatic,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: bodyClose + 1,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: bodyClose + 1, name: qualified });
          i = bodyClose + 1;
          continue;
        }
        if (exprEq !== -1) {
          let eEnd = exprEq + 1;
          let pd = 0;
          let bd = 0;
          while (eEnd < end) {
            const v = tokens[eEnd].normVal;
            if (v === '(') pd++;
            else if (v === ')') pd = Math.max(0, pd - 1);
            else if (v === '{') {
              const c = findMatchingDelim(tokens, eEnd, '{', '}');
              eEnd = c === -1 ? end : c + 1;
              continue;
            } else if (v === '[') bd++;
            else if (v === ']') bd = Math.max(0, bd - 1);
            else if (pd === 0 && bd === 0 && (v === ';' || (tokens[eEnd].newlineBefore && !CONTINUATION_PREV.has(tokens[eEnd - 1]?.normVal) && !CONTINUATION_NEXT.has(v)))) break;
            eEnd++;
          }
          const metrics = measureTokenRangeMetrics(tokens, exprEq + 1, eEnd, 'kotlin');
          symbols.push({
            name,
            qualifiedName: qualified,
            kind: receiver ? 'method' : 'function',
            bodyHash: hashTokenSlice(tokens, declStart, eEnd),
            startLine: tok.line,
            endLine: tokens[Math.max(declStart, eEnd - 1)].line,
            exported: !mods.has('private'),
            receiver,
            statementCount: Math.max(1, metrics.statementCount),
            cyclomatic: metrics.cyclomatic,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: eEnd,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: eEnd, name: qualified });
          i = eEnd;
          continue;
        }
      }
      if (tok.normVal === 'var' && depth >= 1 && tokens[i + 1]?.type === 'ident') {
        fields.push({ name: tokens[i + 1].val, owner: ownerType, mutable: true, line: tok.line });
      }
      if (tok.normVal === '{') {
        const close = findMatchingDelim(tokens, i, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        i = close + 1;
        continue;
      }
      i++;
    }
  };
  parseScope(0, n, null, 0);
}

function findSameLineMods(tokens, declIdx, lookback = 14) {
  const mods = new Set();
  for (let j = declIdx - 1; j >= Math.max(0, declIdx - lookback); j--) {
    const tv = tokens[j].normVal;
    if (tv === ';' || tv === '{' || tv === '}') break;
    if (tokens[j].type === 'ident') mods.add(tv);
    if (tokens[j].newlineBefore) break;
  }
  return mods;
}

const CSHARP_CTRL_KEYWORDS = new Set(['if', 'else', 'for', 'foreach', 'while', 'do', 'switch', 'case', 'catch', 'finally', 'using', 'lock', 'new', 'return', 'throw', 'when', 'nameof', 'typeof', 'sizeof']);

export function scanCSharp(tokens, imports, symbols, types, fields, coveredSpans, topContainerInfo, meta) {
  const n = tokens.length;
  const parseScope = (start, end, ownerType, depth) => {
    let i = start;
    while (i < end) {
      const tok = tokens[i];
      if (tok.normVal === 'namespace') {
        const ns = readDottedIdent(tokens, i + 1);
        if (ns.value) meta.namespace = ns.value;
        i = Math.max(i + 1, ns.next);
        if (tokens[i]?.normVal === '{') {
          const close = findMatchingDelim(tokens, i, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          parseScope(i + 1, close, ownerType, depth);
          i = close + 1;
        }
        continue;
      }
      if (tok.normVal === 'using' && tokens[i + 1]?.normVal !== '(' && tokens[i - 1]?.normVal !== 'await') {
        let j = i + 1;
        if (tokens[j]?.normVal === 'static') j++;
        const first = readDottedIdent(tokens, j);
        if (tokens[first.next]?.normVal === '=') {
          const target = readDottedIdent(tokens, first.next + 1);
          if (target.value) imports.push(target.value);
          i = Math.max(i + 1, target.next);
        } else if (first.value) {
          imports.push(first.value);
          i = Math.max(i + 1, first.next);
        } else {
          i++;
        }
        continue;
      }
      if (['class', 'struct', 'record', 'interface', 'enum'].includes(tok.normVal) && tokens[i - 1]?.normVal !== '.') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        let j = i + 1;
        if (tok.normVal === 'record' && (tokens[j]?.normVal === 'class' || tokens[j]?.normVal === 'struct')) j++;
        if (tokens[j]?.type === 'ident') {
          const typeName = tokens[j].val;
          const qualified = ownerType ? `${ownerType}.${typeName}` : typeName;
          j = skipGenericArgs(tokens, j + 1);
          if (tokens[j]?.normVal === '(') {
            const pClose = findMatchingDelim(tokens, j, '(', ')');
            if (pClose !== -1) j = pClose + 1;
          }
          const supers = [];
          if (tokens[j]?.normVal === ':') {
            j++;
            while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';' && tokens[j].normVal !== 'where') {
              if (tokens[j].type === 'ident') {
                const sId = readDottedIdent(tokens, j);
                supers.push(lastTypeSegment(sId.value));
                j = skipGenericArgs(tokens, sId.next);
              } else j++;
            }
          }
          while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') j++;
          types.push({ name: typeName, qualifiedName: qualified, isExtension: mods.has('partial'), extendsOrImplements: supers });
          if (tokens[j]?.normVal === '{') {
            const close = findMatchingDelim(tokens, j, '{', '}');
            if (close === -1) { topContainerInfo.fallback = true; return; }
            const beforeCount = symbols.length;
            parseScope(j + 1, close, qualified, depth + 1);
            const childSpans = [];
            for (let k = beforeCount; k < symbols.length; k++) {
              if (symbols[k]._parent === qualified) {
                childSpans.push({ start: symbols[k]._startTok, end: symbols[k]._endTok, name: symbols[k].qualifiedName });
              }
            }
            symbols.push({
              name: typeName,
              qualifiedName: qualified,
              kind: tok.normVal,
              bodyHash: hashTokenSlice(tokens, declStart, close + 1, childSpans),
              startLine: tok.line,
              endLine: tokens[close].line,
              exported: !mods.has('private'),
              receiver: ownerType,
              statementCount: 0,
              cyclomatic: 1,
              _parent: ownerType,
              _startTok: declStart,
              _endTok: close + 1,
            });
            if (depth === 0) coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
            i = close + 1;
            continue;
          }
          i = j + 1;
          continue;
        }
      }
      // Method detection inside type body: `Name(...) { ... }` or `Name(...) => ...;`
      if (ownerType && tok.type === 'ident' && !CSHARP_CTRL_KEYWORDS.has(tok.normVal) && tokens[i + 1]?.normVal === '(' && tokens[i - 1]?.normVal !== '.' && tokens[i - 1]?.normVal !== 'new') {
        const pClose = findMatchingDelim(tokens, i + 1, '(', ')');
        if (pClose !== -1) {
          let k = pClose + 1;
          while (k < end && tokens[k].normVal === 'where') {
            while (k < end && tokens[k].normVal !== '{' && tokens[k].normVal !== '=>') k++;
          }
          const mods = findSameLineMods(tokens, i);
          if (tokens[k]?.normVal === '{') {
            const close = findMatchingDelim(tokens, k, '{', '}');
            if (close === -1) { topContainerInfo.fallback = true; return; }
            const qualified = `${ownerType}.${tok.val}`;
            const metrics = measureTokenRangeMetrics(tokens, k + 1, close, 'csharp');
            symbols.push({
              name: tok.val,
              qualifiedName: qualified,
              kind: 'method',
              bodyHash: hashTokenSlice(tokens, i, close + 1),
              startLine: tok.line,
              endLine: tokens[close].line,
              exported: !mods.has('private'),
              receiver: ownerType,
              statementCount: metrics.statementCount,
              cyclomatic: metrics.cyclomatic,
              _parent: ownerType,
              _startTok: i,
              _endTok: close + 1,
            });
            i = close + 1;
            continue;
          }
          if (tokens[k]?.normVal === '=>') {
            let eEnd = k + 1;
            while (eEnd < end && tokens[eEnd].normVal !== ';') eEnd++;
            const qualified = `${ownerType}.${tok.val}`;
            const metrics = measureTokenRangeMetrics(tokens, k + 1, eEnd, 'csharp');
            symbols.push({
              name: tok.val,
              qualifiedName: qualified,
              kind: 'method',
              bodyHash: hashTokenSlice(tokens, i, Math.min(end, eEnd + 1)),
              startLine: tok.line,
              endLine: tokens[Math.min(end - 1, eEnd)].line,
              exported: !mods.has('private'),
              receiver: ownerType,
              statementCount: Math.max(1, metrics.statementCount),
              cyclomatic: metrics.cyclomatic,
              _parent: ownerType,
              _startTok: i,
              _endTok: Math.min(end, eEnd + 1),
            });
            i = eEnd + 1;
            continue;
          }
        }
      }
      // Mutable fields & `{ get; set; }` properties directly inside a type body
      if (ownerType && tok.type === 'ident' && !CSHARP_CTRL_KEYWORDS.has(tok.normVal) && tokens[i - 1]?.normVal !== '.' && tokens[i - 1]?.normVal !== '=') {
        if (tokens[i + 1]?.normVal === '{') {
          const close = findMatchingDelim(tokens, i + 1, '{', '}');
          if (close !== -1) {
            let hasSet = false;
            for (let k = i + 2; k < close; k++) if (tokens[k].normVal === 'set') hasSet = true;
            if (hasSet) fields.push({ name: tok.val, owner: ownerType, mutable: true, line: tok.line });
            i = close + 1;
            continue;
          }
        } else if (tokens[i + 1]?.normVal === ';' || tokens[i + 1]?.normVal === '=') {
          const mods = findSameLineMods(tokens, i);
          if (!mods.has('readonly') && !mods.has('const') && !mods.has('static') && !mods.has('return') && (tokens[i - 1]?.type === 'ident' || tokens[i - 1]?.normVal === '>' || tokens[i - 1]?.normVal === ']' || tokens[i - 1]?.normVal === '?')) {
            fields.push({ name: tok.val, owner: ownerType, mutable: true, line: tok.line });
          }
        }
      }
      if (tok.normVal === '{') {
        const close = findMatchingDelim(tokens, i, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        i = close + 1;
        continue;
      }
      i++;
    }
  };
  parseScope(0, n, null, 0);
}

export function scanGo(rawSrc, tokens, imports, symbols, types, fields, coveredSpans, topContainerInfo, meta) {
  for (const imp of extractGoImports(rawSrc)) imports.push(imp);
  const n = tokens.length;
  let i = 0;
  while (i < n) {
    const tok = tokens[i];
    if (tok.normVal === 'package' && tokens[i + 1]?.type === 'ident') {
      meta.namespace = tokens[i + 1].val;
      i += 2;
      continue;
    }
    if (tok.normVal === 'type' && tokens[i + 1]?.type === 'ident') {
      const declStart = i;
      const typeName = tokens[i + 1].val;
      const kind = tokens[i + 2]?.normVal === 'struct' ? 'struct' : (tokens[i + 2]?.normVal === 'interface' ? 'interface' : 'type');
      types.push({ name: typeName, qualifiedName: typeName, isExtension: false, extendsOrImplements: [] });
      if (tokens[i + 3]?.normVal === '{') {
        const close = findMatchingDelim(tokens, i + 3, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        if (kind === 'struct') {
          let fd = 0;
          for (let k = i + 4; k < close; k++) {
            const kt = tokens[k];
            if (kt.normVal === '{' || kt.normVal === '(' || kt.normVal === '[') fd++;
            else if (kt.normVal === '}' || kt.normVal === ')' || kt.normVal === ']') fd = Math.max(0, fd - 1);
            else if (fd === 0 && kt.type === 'ident' && (k === i + 4 || kt.newlineBefore || tokens[k - 1]?.normVal === ';')) {
              fields.push({ name: kt.val, owner: typeName, mutable: true, line: kt.line });
            }
          }
        }
        symbols.push({
          name: typeName,
          qualifiedName: typeName,
          kind,
          bodyHash: hashTokenSlice(tokens, declStart, close + 1),
          startLine: tok.line,
          endLine: tokens[close].line,
          exported: isExportedIdent(typeName),
          receiver: null,
          statementCount: 0,
          cyclomatic: 1,
          _parent: null,
          _startTok: declStart,
          _endTok: close + 1,
        });
        coveredSpans.push({ start: declStart, end: close + 1, name: typeName });
        i = close + 1;
        continue;
      }
    }
    if (tok.normVal === 'func') {
      const declStart = i;
      let j = i + 1;
      let receiver = null;
      if (tokens[j]?.normVal === '(') {
        const rClose = findMatchingDelim(tokens, j, '(', ')');
        if (rClose !== -1) {
          for (let k = rClose - 1; k > j; k--) {
            if (tokens[k].type === 'ident') { receiver = tokens[k].val; break; }
          }
          j = rClose + 1;
        }
      }
      if (tokens[j]?.type !== 'ident') { i++; continue; }
      const name = tokens[j].val;
      j = skipGenericArgs(tokens, j + 1);
      if (tokens[j]?.normVal === '(') {
        const pClose = findMatchingDelim(tokens, j, '(', ')');
        if (pClose !== -1) j = pClose + 1;
      }
      let bodyOpen = -1;
      while (j < n) {
        if (tokens[j].normVal === '{') { bodyOpen = j; break; }
        if (tokens[j].newlineBefore && !CONTINUATION_PREV.has(tokens[j - 1]?.normVal)) break;
        j++;
      }
      if (bodyOpen !== -1) {
        const close = findMatchingDelim(tokens, bodyOpen, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        const qualified = receiver ? `${receiver}.${name}` : name;
        if (receiver) types.push({ name: receiver, isExtension: true, extendsOrImplements: [] });
        const metrics = measureTokenRangeMetrics(tokens, bodyOpen + 1, close, 'go');
        symbols.push({
          name,
          qualifiedName: qualified,
          kind: receiver ? 'method' : 'function',
          bodyHash: hashTokenSlice(tokens, declStart, close + 1),
          startLine: tok.line,
          endLine: tokens[close].line,
          exported: isExportedIdent(name),
          receiver,
          statementCount: metrics.statementCount,
          cyclomatic: metrics.cyclomatic,
          _parent: null,
          _startTok: declStart,
          _endTok: close + 1,
        });
        coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
        i = close + 1;
        continue;
      }
    }
    i++;
  }
}

export function scanRust(tokens, imports, symbols, types, fields, coveredSpans, topContainerInfo) {
  const n = tokens.length;
  const parseScope = (start, end, ownerType, depth) => {
    let i = start;
    while (i < end) {
      const tok = tokens[i];
      if (tok.normVal === 'use') {
        const pRes = readRustPath(tokens, i + 1);
        if (pRes.value) imports.push(pRes.value);
        i = Math.max(i + 1, pRes.next);
        continue;
      }
      if (tok.normVal === 'mod' && tokens[i + 1]?.type === 'ident') {
        const modName = tokens[i + 1].val;
        if (tokens[i + 2]?.normVal === ';') {
          imports.push(`mod::${modName}`);
          i += 3;
          continue;
        }
        if (tokens[i + 2]?.normVal === '{') {
          const close = findMatchingDelim(tokens, i + 2, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          parseScope(i + 3, close, ownerType, depth);
          i = close + 1;
          continue;
        }
      }
      if (tok.normVal === 'impl' && depth === 0) {
        const declStart = i;
        let j = skipGenericArgs(tokens, i + 1);
        let first = readRustPath(tokens, j);
        j = skipGenericArgs(tokens, first.next);
        let targetRaw = first.value;
        if (tokens[j]?.normVal === 'for') {
          const second = readRustPath(tokens, j + 1);
          targetRaw = second.value;
          j = skipGenericArgs(tokens, second.next);
        }
        while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') j++;
        if (tokens[j]?.normVal === '{') {
          const close = findMatchingDelim(tokens, j, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          const targetName = lastTypeSegment(targetRaw);
          types.push({ name: targetName, isExtension: true, extendsOrImplements: [] });
          parseScope(j + 1, close, targetName, depth + 1);
          coveredSpans.push({ start: declStart, end: close + 1, name: `impl:${targetName}` });
          i = close + 1;
          continue;
        }
      }
      if (['struct', 'enum', 'trait'].includes(tok.normVal) && tokens[i + 1]?.type === 'ident') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        const typeName = tokens[i + 1].val;
        const qualified = ownerType ? `${ownerType}.${typeName}` : typeName;
        let j = skipGenericArgs(tokens, i + 2);
        while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') j++;
        types.push({ name: typeName, qualifiedName: qualified, isExtension: false, extendsOrImplements: [] });
        if (tokens[j]?.normVal === '{') {
          const close = findMatchingDelim(tokens, j, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          if (tok.normVal === 'struct') {
            let fd = 0;
            for (let k = j + 1; k < close; k++) {
              const kt = tokens[k];
              if (kt.normVal === '{' || kt.normVal === '(' || kt.normVal === '[' || kt.normVal === '<') fd++;
              else if (kt.normVal === '}' || kt.normVal === ')' || kt.normVal === ']' || kt.normVal === '>') fd = Math.max(0, fd - 1);
              else if (fd === 0 && kt.type === 'ident' && tokens[k + 1]?.normVal === ':') {
                fields.push({ name: kt.val, owner: qualified, mutable: true, line: kt.line });
              }
            }
          }
          const beforeCount = symbols.length;
          if (tok.normVal === 'trait') parseScope(j + 1, close, qualified, depth + 1);
          const childSpans = [];
          for (let k = beforeCount; k < symbols.length; k++) {
            if (symbols[k]._parent === qualified) {
              childSpans.push({ start: symbols[k]._startTok, end: symbols[k]._endTok, name: symbols[k].qualifiedName });
            }
          }
          symbols.push({
            name: typeName,
            qualifiedName: qualified,
            kind: tok.normVal,
            bodyHash: hashTokenSlice(tokens, declStart, close + 1, childSpans),
            startLine: tok.line,
            endLine: tokens[close].line,
            exported: mods.has('pub'),
            receiver: ownerType,
            statementCount: 0,
            cyclomatic: 1,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: close + 1,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
          i = close + 1;
          continue;
        }
        symbols.push({
          name: typeName,
          qualifiedName: qualified,
          kind: tok.normVal,
          bodyHash: hashTokenSlice(tokens, declStart, Math.min(end, j + 1)),
          startLine: tok.line,
          endLine: tokens[Math.min(end - 1, j)].line,
          exported: mods.has('pub'),
          receiver: ownerType,
          statementCount: 0,
          cyclomatic: 1,
          _parent: ownerType,
          _startTok: declStart,
          _endTok: Math.min(end, j + 1),
        });
        if (depth === 0) coveredSpans.push({ start: declStart, end: Math.min(end, j + 1), name: qualified });
        i = j + 1;
        continue;
      }
      if (tok.normVal === 'fn' && tokens[i + 1]?.type === 'ident') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        const name = tokens[i + 1].val;
        let j = skipGenericArgs(tokens, i + 2);
        if (tokens[j]?.normVal === '(') {
          const pClose = findMatchingDelim(tokens, j, '(', ')');
          if (pClose !== -1) j = pClose + 1;
        }
        let bodyOpen = -1;
        while (j < end) {
          if (tokens[j].normVal === '{') { bodyOpen = j; break; }
          if (tokens[j].normVal === ';') break;
          j++;
        }
        if (bodyOpen !== -1) {
          const close = findMatchingDelim(tokens, bodyOpen, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          const qualified = ownerType ? `${ownerType}.${name}` : name;
          const metrics = measureTokenRangeMetrics(tokens, bodyOpen + 1, close, 'rust');
          symbols.push({
            name,
            qualifiedName: qualified,
            kind: ownerType ? 'method' : 'function',
            bodyHash: hashTokenSlice(tokens, declStart, close + 1),
            startLine: tok.line,
            endLine: tokens[close].line,
            exported: mods.has('pub'),
            receiver: ownerType,
            statementCount: metrics.statementCount,
            cyclomatic: metrics.cyclomatic,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: close + 1,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
          i = close + 1;
          continue;
        }
      }
      if (tok.normVal === '{') {
        const close = findMatchingDelim(tokens, i, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        i = close + 1;
        continue;
      }
      i++;
    }
  };
  parseScope(0, n, null, 0);
}

