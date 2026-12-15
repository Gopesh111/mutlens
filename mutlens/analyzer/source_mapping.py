"""Source module/symbol indexing and test-to-source relationship mapping."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from mutlens.analyzer.ast_utils import (
    ParsedModule,
    ParsedTestFunction,
    expr_to_dotted_name,
    extract_imports,
    iter_own_nodes,
)
from mutlens.models import SourceSymbol, SourceTestLink


@dataclass
class SourceIndex:
    """Indexed non-test Python modules and callable symbols in the repository."""

    root: Path
    files_indexed: int = 0
    module_to_file: dict[str, str] = field(default_factory=dict)
    file_to_module: dict[str, str] = field(default_factory=dict)
    symbols_by_name: dict[str, list[SourceSymbol]] = field(default_factory=dict)
    symbols_by_module: dict[str, list[SourceSymbol]] = field(default_factory=dict)
    symbols_by_file: dict[str, list[SourceSymbol]] = field(default_factory=dict)
    all_symbols: list[SourceSymbol] = field(default_factory=list)

    def resolve_dotted_target(self, target: str) -> tuple[str | None, SourceSymbol | None]:
        """Match a dotted target like `pkg.mod.func` to a known project module/symbol."""
        clean = target.strip()
        if not clean:
            return None, None

        # Exact module match
        if clean in self.module_to_file:
            return clean, None

        parts = clean.split(".")
        # Walk longest module prefix (e.g. `pkg.mod.Class.method` -> module `pkg.mod`, rest `Class.method`)
        for split_idx in range(len(parts) - 1, 0, -1):
            mod_candidate = ".".join(parts[:split_idx])
            if mod_candidate in self.module_to_file:
                rem = ".".join(parts[split_idx:])
                for sym in self.symbols_by_module.get(mod_candidate, []):
                    if sym.qualname == rem or sym.name == parts[-1]:
                        return mod_candidate, sym
                return mod_candidate, None

        return None, None


def file_path_to_module(rel_path: str) -> str:
    """Convert a relative `.py` path (handling `src/` layout) into a dotted module name."""
    parts = list(Path(rel_path).parts)
    if parts and parts[0] == "src" and len(parts) > 1:
        parts = parts[1:]
    if parts and parts[-1] == "__init__.py":
        parts = parts[:-1]
    elif parts and parts[-1].endswith(".py"):
        parts[-1] = parts[-1][:-3]
    return ".".join(p for p in parts if p)


def build_source_index(root: Path, parsed_sources: list[ParsedModule]) -> SourceIndex:
    """Index all parsed non-test Python files into modules and symbol spans."""
    index = SourceIndex(root=root, files_indexed=len(parsed_sources))
    for mod in parsed_sources:
        dotted_mod = file_path_to_module(mod.rel_path)
        if not dotted_mod:
            continue
        index.module_to_file[dotted_mod] = mod.rel_path
        index.file_to_module[mod.rel_path] = dotted_mod

        for stmt in mod.tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sym = SourceSymbol(
                    file=mod.rel_path,
                    module=dotted_mod,
                    name=stmt.name,
                    qualname=stmt.name,
                    start_line=stmt.lineno,
                    end_line=getattr(stmt, "end_lineno", stmt.lineno),
                    is_method=False,
                )
                _register_symbol(index, sym)
            elif isinstance(stmt, ast.ClassDef):
                # Also index class name for instantiation matching
                cls_sym = SourceSymbol(
                    file=mod.rel_path,
                    module=dotted_mod,
                    name=stmt.name,
                    qualname=stmt.name,
                    start_line=stmt.lineno,
                    end_line=getattr(stmt, "end_lineno", stmt.lineno),
                    is_method=False,
                )
                _register_symbol(index, cls_sym)
                for member in stmt.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        msym = SourceSymbol(
                            file=mod.rel_path,
                            module=dotted_mod,
                            name=member.name,
                            qualname=f"{stmt.name}.{member.name}",
                            start_line=member.lineno,
                            end_line=getattr(member, "end_lineno", member.lineno),
                            is_method=True,
                        )
                        _register_symbol(index, msym)
    return index


def _register_symbol(index: SourceIndex, sym: SourceSymbol) -> None:
    index.all_symbols.append(sym)
    index.symbols_by_name.setdefault(sym.name, []).append(sym)
    index.symbols_by_module.setdefault(sym.module, []).append(sym)
    index.symbols_by_file.setdefault(sym.file, []).append(sym)


@dataclass(frozen=True)
class TestModuleContext:
    """Precomputed module-level import and class metadata for fast per-test mapping."""

    alias_to_module: dict[str, str]
    alias_to_symbol: dict[str, str]
    imported_project_modules: set[str]


def prepare_test_module_context(
    test_module: ParsedModule,
    index: SourceIndex,
) -> TestModuleContext:
    """Compute imports and resolved project module set once per test file."""
    alias_to_module, alias_to_symbol = extract_imports(test_module.tree)
    imported_project_modules: set[str] = set()

    for mod_name in alias_to_module.values():
        if mod_name in index.module_to_file:
            imported_project_modules.add(mod_name)
        else:
            for known_mod in index.module_to_file:
                if known_mod == mod_name or known_mod.startswith(mod_name + "."):
                    imported_project_modules.add(known_mod)

    for full_sym in alias_to_symbol.values():
        mod_match, _ = index.resolve_dotted_target(full_sym)
        if mod_match:
            imported_project_modules.add(mod_match)

    return TestModuleContext(
        alias_to_module=alias_to_module,
        alias_to_symbol=alias_to_symbol,
        imported_project_modules=imported_project_modules,
    )


def map_test_to_sources(
    test_module: ParsedModule,
    test_fn: ParsedTestFunction,
    index: SourceIndex,
    ctx: TestModuleContext | None = None,
) -> tuple[list[SourceTestLink], set[str], set[str]]:
    """
    Map a single test function to candidate project source modules/symbols.

    Returns:
        links: list of SourceTestLink records
        exercised_symbols: dotted `module.qualname` strings called in test_fn
        imported_modules: project dotted module names imported in test_module
    """
    if ctx is None:
        ctx = prepare_test_module_context(test_module, index)
    alias_to_module = ctx.alias_to_module
    alias_to_symbol = ctx.alias_to_symbol
    imported_project_modules = ctx.imported_project_modules

    links: list[SourceTestLink] = []
    seen_links: set[tuple[str, str | None, str]] = set()
    exercised_symbols: set[str] = set()

    # Collect calls inside the test body
    called_names: set[str] = set()
    for node in iter_own_nodes(test_fn.node):
        if isinstance(node, ast.Call):
            dotted = expr_to_dotted_name(node.func)
            if dotted:
                called_names.add(dotted)

    for call_expr in called_names:
        resolved = resolve_expression(call_expr, alias_to_module, alias_to_symbol)
        mod_match, sym_match = index.resolve_dotted_target(resolved)
        if sym_match is not None:
            full = f"{sym_match.module}.{sym_match.qualname}"
            exercised_symbols.add(full)
            key = (sym_match.file, sym_match.qualname, "direct_call")
            if key not in seen_links:
                seen_links.add(key)
                links.append(
                    SourceTestLink(
                        test_file=test_module.rel_path,
                        test_name=test_fn.qualname,
                        source_file=sym_match.file,
                        source_module=sym_match.module,
                        symbol_name=sym_match.qualname,
                        link_kind="direct_call",
                    )
                )
        elif mod_match is not None:
            key = (index.module_to_file[mod_match], None, "module_import")
            if key not in seen_links:
                seen_links.add(key)
                links.append(
                    SourceTestLink(
                        test_file=test_module.rel_path,
                        test_name=test_fn.qualname,
                        source_file=index.module_to_file[mod_match],
                        source_module=mod_match,
                        symbol_name=None,
                        link_kind="module_import",
                    )
                )
        else:
            # Handle method calls on instances e.g. `svc.compute(...)` where `compute` is a unique/imported method
            tail = call_expr.split(".")[-1]
            for mod_name in imported_project_modules:
                for sym in index.symbols_by_module.get(mod_name, []):
                    if sym.name == tail:
                        exercised_symbols.add(f"{sym.module}.{sym.qualname}")
                        key = (sym.file, sym.qualname, "direct_call")
                        if key not in seen_links:
                            seen_links.add(key)
                            links.append(
                                SourceTestLink(
                                    test_file=test_module.rel_path,
                                    test_name=test_fn.qualname,
                                    source_file=sym.file,
                                    source_module=sym.module,
                                    symbol_name=sym.qualname,
                                    link_kind="direct_call",
                                )
                            )

    # Module-import links for imported project modules not yet linked directly
    for mod_name in sorted(imported_project_modules):
        src_file = index.module_to_file[mod_name]
        if not any(lnk.source_file == src_file for lnk in links):
            links.append(
                SourceTestLink(
                    test_file=test_module.rel_path,
                    test_name=test_fn.qualname,
                    source_file=src_file,
                    source_module=mod_name,
                    symbol_name=None,
                    link_kind="module_import",
                )
            )

    # Naming-convention fallback if no imports resolved (e.g. indirect fixture injection)
    if not links:
        test_stem = Path(test_module.rel_path).stem
        if test_stem.startswith("test_"):
            target_stem = test_stem[5:]
            for mod_name, src_file in index.module_to_file.items():
                if Path(src_file).stem == target_stem:
                    links.append(
                        SourceTestLink(
                            test_file=test_module.rel_path,
                            test_name=test_fn.qualname,
                            source_file=src_file,
                            source_module=mod_name,
                            symbol_name=None,
                            link_kind="name_match",
                        )
                    )

    return links, exercised_symbols, imported_project_modules


def resolve_expression(
    dotted: str,
    alias_to_module: dict[str, str],
    alias_to_symbol: dict[str, str],
) -> str:
    """Expand a local imported name or module alias into a full dotted reference."""
    parts = dotted.split(".")
    head = parts[0]
    if head in alias_to_symbol:
        base = alias_to_symbol[head]
        return f"{base}.{'.'.join(parts[1:])}" if len(parts) > 1 else base
    if head in alias_to_module:
        base = alias_to_module[head]
        return f"{base}.{'.'.join(parts[1:])}" if len(parts) > 1 else base
    return dotted
