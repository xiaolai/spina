/**
 * `cabi-bytes` v1 7-symbol fixed C header & typed native wrapper stub generator.
 * Mutually exclusive with `bridge = "uniffi"` on `inproc` (Decision #398).
 */

import { CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS, resolvePaths } from '../kernel/constants.mjs';
import { generatedBanner } from '../kernel/hash.mjs';
import { safeKotlinPkg } from '../kernel/utils.mjs';

function renderCHeader(banner) {
  return [
    banner,
    '#ifndef SPINA_KERNEL_ABI_H',
    '#define SPINA_KERNEL_ABI_H',
    '',
    '#include <stddef.h>',
    '#include <stdint.h>',
    '',
    `#define SPINA_KERNEL_ABI_VERSION ${CABI_BYTES_ABI_VERSION}u`,
    '',
    '#ifdef __cplusplus',
    'extern "C" {',
    '#endif',
    '',
    'typedef struct SpinaKernelHandle SpinaKernelHandle;',
    '',
    'typedef struct SpinaBuf {',
    '    uint8_t *ptr;',
    '    size_t len;',
    '    size_t cap;',
    '} SpinaBuf;',
    '',
    'uint32_t spina_kernel_abi_version(void);',
    'int32_t spina_kernel_open(const uint8_t *cfg_ptr, size_t cfg_len, SpinaKernelHandle **out_handle, SpinaBuf *out_buf);',
    'int32_t spina_kernel_dispatch(SpinaKernelHandle *handle, const uint8_t *cmd_ptr, size_t cmd_len, SpinaBuf *out_buf);',
    'int32_t spina_kernel_snapshot(SpinaKernelHandle *handle, SpinaBuf *out_buf);',
    'int32_t spina_kernel_poll_effects(SpinaKernelHandle *handle, uint32_t max_items, SpinaBuf *out_buf);',
    'void spina_kernel_close(SpinaKernelHandle *handle);',
    'void spina_buf_free(SpinaBuf buf);',
    '',
    '#ifdef __cplusplus',
    '}',
    '#endif',
    '',
    '#endif /* SPINA_KERNEL_ABI_H */',
    '',
  ].join('\n');
}

function renderSwiftStub(banner) {
  return [
    banner,
    'import Foundation',
    '',
    `public enum SpinaKernelBridge {`,
    `    public static let expectedAbiVersion: UInt32 = ${CABI_BYTES_ABI_VERSION}`,
    '    public static let symbols: [String] = [',
    ...CABI_BYTES_SYMBOLS.map((s) => `        "${s}",`),
    '    ]',
    '    public static func verifyAbiVersion(_ actual: UInt32) -> Bool {',
    '        actual == expectedAbiVersion',
    '    }',
    '}',
    '',
  ].join('\n');
}

function renderKotlinStub(pkgSlug, banner) {
  return [
    banner,
    `package com.spina.${pkgSlug}.generated`,
    '',
    'object SpinaKernelBridge {',
    `    const val EXPECTED_ABI_VERSION: Int = ${CABI_BYTES_ABI_VERSION}`,
    '    val SYMBOLS: List<String> = listOf(',
    ...CABI_BYTES_SYMBOLS.map((s) => `        "${s}",`),
    '    )',
    '    external fun spinaKernelAbiVersion(): Int',
    '    external fun spinaKernelOpen(cfg: ByteArray): ByteArray',
    '    external fun spinaKernelDispatch(handle: Long, cmd: ByteArray): ByteArray',
    '    external fun spinaKernelSnapshot(handle: Long): ByteArray',
    '    external fun spinaKernelPollEffects(handle: Long, maxItems: Int): ByteArray',
    '    external fun spinaKernelClose(handle: Long)',
    '    external fun spinaBufFree(ptr: Long, len: Long, cap: Long)',
    '}',
    '',
  ].join('\n');
}

function renderHarmonyStub(banner) {
  return [
    banner,
    '// Thin ohos-rs (napi-ohos) closed nominal @Sendable facade — zero any/unknown.',
    'export interface SpinaKernelEnvelope {',
    '  readonly ok: boolean;',
    '  readonly code: number;',
    '  readonly payload: Uint8Array;',
    '}',
    '',
    `export const SPINA_KERNEL_ABI_VERSION: number = ${CABI_BYTES_ABI_VERSION};`,
    'export const SPINA_KERNEL_SYMBOLS: ReadonlyArray<string> = [',
    ...CABI_BYTES_SYMBOLS.map((s) => `  '${s}',`),
    '];',
    '',
  ].join('\n');
}

function renderCSharpStub(banner) {
  return [
    banner,
    '// Import companion SpinaKernelBridge.props in consuming .csproj (enables AllowUnsafeBlocks for LibraryImport).',
    'using System;',
    'using System.Runtime.InteropServices;',
    '',
    'namespace Spina.Generated;',
    '',
    'public static partial class SpinaKernelBridge',
    '{',
    `    public const uint ExpectedAbiVersion = ${CABI_BYTES_ABI_VERSION};`,
    '    [StructLayout(LayoutKind.Sequential)]',
    '    public struct SpinaBuf { public IntPtr Ptr; public nuint Len; public nuint Cap; }',
    '    [LibraryImport("spina_kernel")] public static partial uint spina_kernel_abi_version();',
    '    [LibraryImport("spina_kernel")] public static partial int spina_kernel_open(IntPtr cfgPtr, nuint cfgLen, out IntPtr outHandle, out SpinaBuf outBuf);',
    '    [LibraryImport("spina_kernel")] public static partial int spina_kernel_dispatch(IntPtr handle, IntPtr cmdPtr, nuint cmdLen, out SpinaBuf outBuf);',
    '    [LibraryImport("spina_kernel")] public static partial int spina_kernel_snapshot(IntPtr handle, out SpinaBuf outBuf);',
    '    [LibraryImport("spina_kernel")] public static partial int spina_kernel_poll_effects(IntPtr handle, uint maxItems, out SpinaBuf outBuf);',
    '    [LibraryImport("spina_kernel")] public static partial void spina_kernel_close(IntPtr handle);',
    '    [LibraryImport("spina_kernel")] public static partial void spina_buf_free(SpinaBuf buf);',
    '}',
    '',
  ].join('\n');
}

function renderWebStub(banner) {
  return [
    banner,
    `export const SPINA_KERNEL_ABI_VERSION = ${CABI_BYTES_ABI_VERSION} as const;`,
    'export const SPINA_KERNEL_SYMBOLS = [',
    ...CABI_BYTES_SYMBOLS.map((s) => `  '${s}',`),
    '] as const;',
    'export interface SpinaKernelClient {',
    '  abiVersion(): number;',
    '  dispatch(cmdBytes: Uint8Array): Uint8Array;',
    '  snapshot(): Uint8Array;',
    '  pollEffects(maxItems: number): Uint8Array;',
    '  close(): void;',
    '}',
    '',
  ].join('\n');
}

function renderGoStub(banner) {
  return [
    banner,
    '// Pure Go (zero cgo) contract constants & symbol inventory matching core/include/spina_kernel.h.',
    'package generated',
    '',
    `const SpinaKernelABIVersion uint32 = ${CABI_BYTES_ABI_VERSION}`,
    '',
    'var SpinaKernelSymbols = []string{',
    ...CABI_BYTES_SYMBOLS.map((s) => `\t"${s}",`),
    '}',
    '',
    'type SpinaBuf struct {',
    '\tPtr uintptr',
    '\tLen uintptr',
    '\tCap uintptr',
    '}',
    '',
    'func VerifyABIVersion(actual uint32) bool {',
    '\treturn actual == SpinaKernelABIVersion',
    '}',
    '',
  ].join('\n');
}

export function generateCabi(config, abiSha256) {
  if (config.archetype !== 'inproc') return [];
  const banner = generatedBanner(abiSha256, 'slash', 'abi');
  if (config.core.bridge === 'uniffi') {
    return [
      {
        relPath: 'generated/ffi-profile.json',
        content: JSON.stringify({
          bridge: 'uniffi',
          mutually_exclusive_with: 'cabi-bytes',
          windows_bindgen: 'uniffi-bindgen-cs',
          harmony_binding: 'ohos-rs (napi-ohos)',
          abi_sha256: abiSha256,
        }, null, 2) + '\n',
      },
    ];
  }

  const platforms = new Set(config.platforms);
  const p = resolvePaths(config);
  const pkgSlug = safeKotlinPkg(config.app_name);
  const outputs = [
    { relPath: `${p.core}/include/spina_kernel.h`, content: renderCHeader(banner) },
    {
      relPath: 'generated/ffi-coverage.json',
      content: JSON.stringify({
        bridge: 'cabi-bytes',
        abi_version: CABI_BYTES_ABI_VERSION,
        symbols: [...CABI_BYTES_SYMBOLS],
        platforms: config.platforms.filter((pl) => !(pl === 'linux' && (config.targets?.linux ?? 'rust') === 'none')),
        abi_sha256: abiSha256,
      }, null, 2) + '\n',
    },
  ];
  if (platforms.has('macos') || platforms.has('ios')) {
    outputs.push({ relPath: `${p.apple}/Generated/SpinaKernelBridge.generated.swift`, content: renderSwiftStub(banner) });
  }
  if (platforms.has('android')) {
    outputs.push({ relPath: `${p.android}/generated/SpinaKernelBridge.generated.kt`, content: renderKotlinStub(pkgSlug, banner) });
  }
  if (platforms.has('harmony')) {
    outputs.push({ relPath: `${p.harmony}/generated/SpinaKernelBridge.generated.ets`, content: renderHarmonyStub(banner) });
  }
  if (platforms.has('windows')) {
    outputs.push(
      { relPath: `${p.windows}/Generated/SpinaKernelBridge.g.cs`, content: renderCSharpStub(banner) },
      { relPath: `${p.windows}/Generated/SpinaKernelBridge.props`, content: `${generatedBanner(abiSha256, 'xml', 'abi')}\n<Project>\n  <PropertyGroup>\n    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>\n  </PropertyGroup>\n</Project>\n` },
    );
  }
  if (platforms.has('web')) {
    outputs.push({ relPath: `${p.web}/generated/spina-kernel-bridge.generated.ts`, content: renderWebStub(banner) });
  }
  if (platforms.has('linux') && (config.targets?.linux ?? 'rust') === 'ts') {
    outputs.push({ relPath: `${p.linux}/generated/spina-kernel-bridge.generated.ts`, content: renderWebStub(banner) });
  }
  if (platforms.has('linux') && (config.targets?.linux ?? 'rust') === 'go') {
    outputs.push({ relPath: `${p.linux}/generated/spina_kernel_bridge.go`, content: renderGoStub(banner) });
  }
  return outputs;
}
