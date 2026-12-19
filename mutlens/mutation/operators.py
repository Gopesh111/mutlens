"""Conservative, high-signal Python AST mutation operators."""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass
import hashlib

from mutlens.analyzer.ast_utils import ParsedModule, safe_unparse
from mutlens.analyzer.source_mapping import file_path_to_module
from mutlens.models import MutantSpec


@dataclass(frozen=True)
class GeneratedMutant:
    """A concrete mutant spec paired with full mutated module source code."""

    spec: MutantSpec
    mutated_source: str


_REL_SWAP: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.GtE: ast.Gt,
    ast.Gt: ast.GtE,
    ast.LtE: ast.Lt,
    ast.Lt: ast.LtE,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}

_ARITH_SWAP: dict[type[ast.operator], type[ast.operator]] = {
    ast.Add: ast.Sub,
    ast.Sub: ast.Add,
    ast.Mult: ast.Div,
    ast.Div: ast.Mult,
    ast.FloorDiv: ast.Div,
    ast.Mod: ast.Mult,
}

_BOOL_SWAP: dict[type[ast.boolop], type[ast.boolop]] = {
    ast.And: ast.Or,
    ast.Or: ast.And,
}


@dataclass(frozen=True)
class _PendingMutant:
    """Lightweight mutant descriptor before expensive AST copy/unparse materialization."""

    spec: MutantSpec
    mod: ParsedModule
    node_idx: int
    mutator: object


def generate_mutants(
    parsed_sources: list[ParsedModule],
    max_mutants: int = 60,
    target_lines_by_file: dict[str, set[int]] | None = None,
    preferred_symbols_by_file: dict[str, set[str]] | None = None,
) -> list[GeneratedMutant]:
    """
    Generate conservative AST mutants across parsed source modules.

    Round-robins lightweight candidates across files first, then deep-copies
    and unparses only up to `max_mutants` materialized mutants.
    """
    per_file_pending: list[list[_PendingMutant]] = []

    for mod in parsed_sources:
        if target_lines_by_file is not None and mod.rel_path not in target_lines_by_file:
            continue
        allowed_lines = target_lines_by_file.get(mod.rel_path) if target_lines_by_file else None
        preferred_syms = (
            preferred_symbols_by_file.get(mod.rel_path) if preferred_symbols_by_file else None
        )
        pending = _collect_pending_for_module(
            mod,
            allowed_lines=allowed_lines,
            preferred_symbols=preferred_syms,
        )
        if pending:
            per_file_pending.append(pending)

    # Round-robin across files, materializing AST copies lazily up to max_mutants
    selected: list[GeneratedMutant] = []
    cursors = [0] * len(per_file_pending)
    while len(selected) < max_mutants:
        added_any = False
        for b_idx, bucket in enumerate(per_file_pending):
            while cursors[b_idx] < len(bucket):
                cand = bucket[cursors[b_idx]]
                cursors[b_idx] += 1
                mutated_src = _apply_mutation_at_index(cand.mod.tree, cand.node_idx, cand.mutator)
                if mutated_src is None or mutated_src == cand.mod.source:
                    continue
                selected.append(GeneratedMutant(spec=cand.spec, mutated_source=mutated_src))
                added_any = True
                break
            if len(selected) >= max_mutants:
                break
        if not added_any:
            break

    return selected


def _build_node_index_map(root: ast.AST) -> dict[int, int]:
    return {id(node): idx for idx, node in enumerate(_iter_dfs(root))}


def _collect_pending_for_module(
    mod: ParsedModule,
    allowed_lines: set[int] | None = None,
    preferred_symbols: set[str] | None = None,
) -> list[_PendingMutant]:
    module_name = file_path_to_module(mod.rel_path) or mod.rel_path
    results: list[_PendingMutant] = []
    seen_keys: set[tuple[int, str, str]] = set()
    node_idx_by_id: dict[int, int] | None = None

    # Collect top-level functions and class methods with paths into `mod.tree`
    func_entries = _collect_function_entries(mod.tree)

    # Prioritize functions linked to tests if provided; fall back to all functions if none match
    if preferred_symbols:
        matching = [e for e in func_entries if e[0] in preferred_symbols]
        if matching:
            func_entries = matching

    for qualname, fn_node in func_entries:
        # Skip dunder boilerplate like __repr__ unless specifically targeted
        short_name = qualname.split(".")[-1]
        if short_name in {"__repr__", "__str__"} and not preferred_symbols:
            continue

        for target_node in ast.walk(fn_node):
            line = getattr(target_node, "lineno", None)
            if line is None:
                continue
            if allowed_lines is not None and line not in allowed_lines:
                continue

            candidates = _candidate_mutations_for_node(target_node)
            for operator, desc, orig_snip, mut_snip, mutator in candidates:
                dedup_key = (line, operator, mut_snip)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                if node_idx_by_id is None:
                    node_idx_by_id = _build_node_index_map(mod.tree)
                node_idx = node_idx_by_id.get(id(target_node))
                if node_idx is None:
                    continue

                raw_id = f"{mod.rel_path}:{line}:{operator}:{mut_snip}"
                mutant_id = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:10]
                spec = MutantSpec(
                    mutant_id=mutant_id,
                    operator=operator,
                    file=mod.rel_path,
                    module=module_name,
                    func_name=qualname,
                    line=line,
                    end_line=getattr(target_node, "end_lineno", line),
                    original_snippet=orig_snip,
                    mutated_snippet=mut_snip,
                    description=desc,
                )
                results.append(
                    _PendingMutant(
                        spec=spec,
                        mod=mod,
                        node_idx=node_idx,
                        mutator=mutator,
                    )
                )

    return results


def _collect_function_entries(
    tree: ast.Module,
) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    entries: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            entries.append((stmt.name, stmt))
        elif isinstance(stmt, ast.ClassDef):
            for member in stmt.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    entries.append((f"{stmt.name}.{member.name}", member))
    return entries


def _candidate_mutations_for_node(node: ast.AST):
    """Yield (operator, description, orig_snip, mut_snip, mutator_fn) for a node."""
    # 1. ROR: Relational comparison swap
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        op_type = type(node.ops[0])
        if op_type in _REL_SWAP:
            new_op_cls = _REL_SWAP[op_type]
            orig = safe_unparse(node)

            def _mutate_ror(clone: ast.AST, cls=new_op_cls) -> None:
                assert isinstance(clone, ast.Compare)
                clone.ops[0] = cls()

            preview = copy.deepcopy(node)
            _mutate_ror(preview)
            mut = safe_unparse(preview)
            yield (
                "ROR",
                f"Replaced `{orig}` with `{mut}`",
                orig,
                mut,
                _mutate_ror,
            )

        # CBR on right-hand numeric literal inside comparison (`x >= 10` -> `x >= 11`, `x == 0` -> `x == 1`)
        comp = node.comparators[0]
        if (
            isinstance(comp, ast.Constant)
            and isinstance(comp.value, int)
            and not isinstance(comp.value, bool)
            and -10000 <= comp.value <= 10000
        ):
            new_val = 1 if comp.value == 0 else comp.value + 1
            orig = safe_unparse(node)

            def _mutate_cbr_cmp(clone: ast.AST, val=new_val) -> None:
                assert isinstance(clone, ast.Compare)
                clone.comparators[0] = ast.Constant(value=val)

            preview = copy.deepcopy(node)
            _mutate_cbr_cmp(preview)
            mut = safe_unparse(preview)
            yield (
                "CBR",
                f"Changed comparison constant `{orig}` to `{mut}`",
                orig,
                mut,
                _mutate_cbr_cmp,
            )

    # 2. BCR: Boolean operator (`and` <-> `or`) or `not x` -> `x`
    if isinstance(node, ast.BoolOp) and type(node.op) in _BOOL_SWAP:
        new_bool_cls = _BOOL_SWAP[type(node.op)]
        orig = safe_unparse(node)

        def _mutate_bcr_bool(clone: ast.AST, cls=new_bool_cls) -> None:
            assert isinstance(clone, ast.BoolOp)
            clone.op = cls()

        preview = copy.deepcopy(node)
        _mutate_bcr_bool(preview)
        mut = safe_unparse(preview)
        yield (
            "BCR",
            f"Swapped boolean operator `{orig}` to `{mut}`",
            orig,
            mut,
            _mutate_bcr_bool,
        )

    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        orig = safe_unparse(node)
        mut = safe_unparse(node.operand)

        def _replace_not(clone: ast.AST) -> ast.AST:
            assert isinstance(clone, ast.UnaryOp)
            return clone.operand

        yield (
            "BCR",
            f"Removed `not` in `{orig}` -> `{mut}`",
            orig,
            mut,
            _replace_not,
        )

    # 3. AOR: Arithmetic binary operator swap (skip string/sequence literals)
    if isinstance(node, ast.BinOp) and type(node.op) in _ARITH_SWAP:
        if not _is_string_or_seq_expr(node.left) and not _is_string_or_seq_expr(node.right):
            new_arith_cls = _ARITH_SWAP[type(node.op)]
            orig = safe_unparse(node)

            def _mutate_aor(clone: ast.AST, cls=new_arith_cls) -> None:
                assert isinstance(clone, ast.BinOp)
                clone.op = cls()

            preview = copy.deepcopy(node)
            _mutate_aor(preview)
            mut = safe_unparse(preview)
            yield (
                "AOR",
                f"Swapped arithmetic operator `{orig}` to `{mut}`",
                orig,
                mut,
                _mutate_aor,
            )

    # 4. RVR & CBR on `return` statements
    if isinstance(node, ast.Return) and node.value is not None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, bool):
            flipped = not node.value.value
            orig = safe_unparse(node)

            def _mutate_ret_bool(clone: ast.AST, val=flipped) -> None:
                assert isinstance(clone, ast.Return)
                clone.value = ast.Constant(value=val)

            preview = copy.deepcopy(node)
            _mutate_ret_bool(preview)
            mut = safe_unparse(preview)
            yield (
                "CBR",
                f"Flipped boolean return `{orig}` to `{mut}`",
                orig,
                mut,
                _mutate_ret_bool,
            )
        elif not (isinstance(node.value, ast.Constant) and node.value.value is None):
            orig = safe_unparse(node)

            def _mutate_rvr(clone: ast.AST) -> None:
                assert isinstance(clone, ast.Return)
                clone.value = ast.Constant(value=None)

            yield (
                "RVR",
                f"Replaced `{orig}` with `return None`",
                orig,
                "return None",
                _mutate_rvr,
            )

    # 5. ESR: Exception raise removal (`raise Exc(...)` -> `pass`)
    if isinstance(node, ast.Raise) and node.exc is not None:
        orig = safe_unparse(node)

        def _replace_raise(clone: ast.AST) -> ast.AST:
            return ast.Pass()

        yield (
            "ESR",
            f"Removed exception `{orig}` (replaced with `pass`)",
            orig,
            "pass",
            _replace_raise,
        )


def _is_string_or_seq_expr(node: ast.AST) -> bool:
    if isinstance(node, (ast.JoinedStr, ast.List, ast.Tuple)):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return True
    return False


def _apply_indexed_mutation(
    original_tree: ast.Module,
    target_node: ast.AST,
    mutator,
) -> str | None:
    """Locate `target_node` by DFS preorder index in a deep copy and apply `mutator`."""
    target_idx = _find_node_index(original_tree, target_node)
    if target_idx is None:
        return None
    return _apply_mutation_at_index(original_tree, target_idx, mutator)


def _apply_mutation_at_index(
    original_tree: ast.Module,
    target_idx: int,
    mutator,
) -> str | None:
    tree_copy = copy.deepcopy(original_tree)
    clone_node = _get_node_by_index(tree_copy, target_idx)
    if clone_node is None:
        return None

    replacement = mutator(clone_node)
    if replacement is not None and replacement is not clone_node:
        _replace_node_in_tree(tree_copy, clone_node, replacement)

    ast.fix_missing_locations(tree_copy)
    try:
        return ast.unparse(tree_copy) + "\n"
    except Exception:
        return None


def _find_node_index(root: ast.AST, target: ast.AST) -> int | None:
    for idx, node in enumerate(_iter_dfs(root)):
        if node is target:
            return idx
    return None


def _get_node_by_index(root: ast.AST, target_idx: int) -> ast.AST | None:
    for idx, node in enumerate(_iter_dfs(root)):
        if idx == target_idx:
            return node
    return None


def _iter_dfs(node: ast.AST):
    yield node
    for child in ast.iter_child_nodes(node):
        yield from _iter_dfs(child)


def _replace_node_in_tree(root: ast.AST, old_node: ast.AST, new_node: ast.AST) -> bool:
    for parent in _iter_dfs(root):
        for field, value in ast.iter_fields(parent):
            if value is old_node:
                setattr(parent, field, new_node)
                return True
            if isinstance(value, list):
                for idx, item in enumerate(value):
                    if item is old_node:
                        value[idx] = new_node
                        return True
    return False
