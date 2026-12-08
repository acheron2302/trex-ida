// Inter-procedural type propagation across call edges - see
// analysis/interproc.hpp.
//
// `run_trex_pipeline_interproc` mirrors the phase order of
// `src/trex/pipeline.cpp` verbatim, with the call-edge joins inserted between
// structural inference and the aggregate analysis. Because the join happens in
// the program-wide type container and every later phase reads that container,
// no re-analysis round is needed: a merged pointee already carries the
// colocated fields observed on both sides of the call, which is exactly what
// the aggregate analysis needs to see.

#include <analysis/interproc.hpp>
#include <analysis/global_closure.hpp>

#include <algorithm>
#include <map>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

#include <trex/aggregate_types.hpp>
#include <trex/c_type_printer.hpp>
#include <trex/inference_config.hpp>
#include <trex/serialize_structural.hpp>
#include <trex/starts_at_analysis.hpp>
#include <trex/type_rounding.hpp>

namespace trex::interproc {

namespace {

using ::trex::Index;
using ::trex::StructuralTypes;

/// The SSA variable of the IL variable `var` inside function `func`, if the
/// analysis has one.
std::optional<trex::ssa::Variable>
ssa_var_of(const StructuralTypes& types, size_t func, const trex::Variable& var)
{
  if (types.ssa == nullptr)
    return std::nullopt;
  std::optional<std::vector<trex::ssa::Variable>> matching =
    types.ssa->get_first_matching_variables_for(var, func);
  if (!matching.has_value())
    return std::nullopt;
  for (const trex::ssa::Variable& sv : *matching) {
    if (types.get_type_index(sv).has_value())
      return sv;
  }
  return std::nullopt;
}

/// Like `ssa_var_of`, but walks every SSA version of the IL variable. The frontend's
/// "first matching" list can start with an untyped function-start placeholder for a register
/// parameter; the typed version is further down the list.
std::optional<trex::ssa::Variable>
typed_ssa_var_of(const StructuralTypes& types, size_t func, const trex::Variable& var)
{
  if (types.ssa == nullptr)
    return std::nullopt;
  std::optional<std::vector<trex::ssa::Variable>> matching =
    types.ssa->get_all_matching_variables_for(var, func);
  if (!matching.has_value())
    return std::nullopt;
  // A register can be reused inside the function, so several SSA versions share the IL variable.
  // The parameter itself is the version defined at the function start; prefer it, because it is
  // the value the caller passed and the one the co-location constraints are keyed by.
  for (const trex::ssa::Variable& sv : *matching) {
    if (sv.kind != trex::ssa::Variable::Kind::Variable)
      continue;
    if (sv.var.idx >= types.ssa->ssa_vars.size())
      continue;
    if (types.ssa->ssa_vars[sv.var.idx].kind
        == trex::ssa::SSAVarDefinition::Kind::ValueAtFunctionStart
        && types.get_type_index(sv).has_value())
      return sv;
  }
  for (const trex::ssa::Variable& sv : *matching) {
    if (sv.kind == trex::ssa::Variable::Kind::Variable
        && types.get_type_index(sv).has_value())
      return sv;
  }
  return std::nullopt;
}

/// The SSA variable of a function's *parameter*. The SSA keeps the parameter's definition at the
/// function start, which the "normal variables of a function" list does not include, so the
/// parameter is found through the function's inputs: by address location when the parameter has
/// one, and by position otherwise (a parameter passed on the stack has an "IL address" input).
std::optional<trex::ssa::Variable>
parameter_ssa_var(const StructuralTypes& types,
                  size_t func,
                  const trex::Variable& il_var,
                  size_t param_index)
{
  if (types.ssa == nullptr || types.ssa->program->functions.size() <= func)
    return std::nullopt;
  const size_t start_il = types.ssa->program->functions[func].entry.second;
  const std::vector<trex::ssa::Variable> inputs = types.ssa->get_function_inputs(start_il);
  for (const trex::ssa::Variable& candidate : inputs) {
    if (candidate.var.idx >= types.ssa->ssa_vars.size())
      continue;
    const trex::ssa::SSAVarDefinition& def = types.ssa->ssa_vars[candidate.var.idx];
    if (def.asloc.address_space_idx == il_var.address_space_idx
        && def.asloc.offset == il_var.offset)
      return candidate;
  }
  if (param_index < inputs.size())
    return inputs[param_index];
  return std::nullopt;
}

/// A pointer value expressed as `base + offset` (the shape of `p->field` addresses passed to
/// out-of-line helpers). `base` is an SSA variable whose type, when it has `pointer_to`, is the
/// aggregate that owns the field at `offset`.
struct FieldBase
{
  trex::ssa::Variable base;
  int64_t offset = 0;
};

/// Walk an SSA value back through `Copy` and constant `IntAdd`/`IntSub` to the base pointer and
/// field offset. Phi nodes are deliberately not followed: different incoming bases would make a
/// single offset meaningless.
std::optional<FieldBase>
resolve_field_base(const StructuralTypes& types, const trex::ssa::Variable& value, size_t depth)
{
  if (types.ssa == nullptr || depth > 16)
    return std::nullopt;
  if (value.kind != trex::ssa::Variable::Kind::Variable)
    return std::nullopt;
  if (value.var.idx >= types.ssa->ssa_vars.size())
    return std::nullopt;
  const trex::ssa::SSAVarDefinition& def = types.ssa->ssa_vars[value.var.idx];
  if (def.kind == trex::ssa::SSAVarDefinition::Kind::ValueAtFunctionStart)
    return FieldBase{ value, 0 };
  if (def.kind != trex::ssa::SSAVarDefinition::Kind::ILInstruction)
    return std::nullopt;
  if (def.il_pc >= types.ssa->program->instructions.size())
    return std::nullopt;

  const trex::Instruction& ins = types.ssa->program->instructions[def.il_pc];
  if (ins.op.kind == OpKind::Copy) {
    return resolve_field_base(types, types.ssa->get_input_variable(def.il_pc, 0), depth + 1);
  }
  if (ins.op.kind != OpKind::IntAdd && ins.op.kind != OpKind::IntSub)
    return std::nullopt;

  const trex::ssa::Variable in0 = types.ssa->get_input_variable(def.il_pc, 0);
  const trex::ssa::Variable in1 = types.ssa->get_input_variable(def.il_pc, 1);
  auto constant = [](const trex::ssa::Variable& v) -> std::optional<int64_t>
  {
    if (v.kind == trex::ssa::Variable::Kind::ConstantValue)
      return (int64_t)v.value;
    return std::nullopt;
  };

  if (const std::optional<int64_t> delta = constant(in1);
      delta.has_value() && in0.kind == trex::ssa::Variable::Kind::Variable)
  {
    std::optional<FieldBase> base = resolve_field_base(types, in0, depth + 1);
    if (base.has_value()) {
      base->offset += ins.op.kind == OpKind::IntAdd ? *delta : -*delta;
      return base;
    }
  }
  if (ins.op.kind == OpKind::IntAdd) {
    if (const std::optional<int64_t> delta = constant(in0);
        delta.has_value() && in1.kind == trex::ssa::Variable::Kind::Variable)
    {
      std::optional<FieldBase> base = resolve_field_base(types, in1, depth + 1);
      if (base.has_value()) {
        base->offset += *delta;
        return base;
      }
    }
  }
  return std::nullopt;
}

/// If the caller argument is `base + offset` and the callee parameter is a pointer, attach the
/// callee pointee to the caller's aggregate at that offset. Without this, the helper's layout
/// lives on a temporary pointer and never becomes a field of `p`.
bool
bind_rebased_field(StructuralTypes& types,
                   size_t caller_func,
                   const trex::Variable& arg,
                   size_t callee_func,
                   const std::optional<trex::Variable>& param,
                   size_t param_position,
                   std::optional<uint64_t> extra_offset,
                   const AggregateTypes *aggregates,
                   const AggregateTypes *pre_aggregates,
                   Stats& stats,
                   ClosureStats* closure_stats)
{
  if (!param.has_value() || types.ssa == nullptr)
    return false;
  std::optional<std::vector<trex::ssa::Variable>> arg_versions =
    types.ssa->get_all_matching_variables_for(arg, caller_func);
  if (!arg_versions.has_value())
    return false;
  std::optional<FieldBase> field_base;
  std::optional<FieldBase> zero_base;
  std::optional<FieldBase> typed_base;
  for (const trex::ssa::Variable& version : *arg_versions) {
    if (version.kind != trex::ssa::Variable::Kind::Variable)
      continue;
    if (!typed_base.has_value() && types.get_type_index(version).has_value())
      typed_base = FieldBase{ version, 0 };
    std::optional<FieldBase> candidate = resolve_field_base(types, version, 0);
    if (!candidate.has_value())
      continue;
    if (candidate->offset > 0) {
      field_base = candidate;
      break;
    }
    if (candidate->offset == 0 && !zero_base.has_value())
      zero_base = candidate;
  }
  if (!field_base.has_value())
    field_base = zero_base;
  if (!field_base.has_value())
    field_base = typed_base;
  if (!field_base.has_value())
    return false;
  ++stats.rebase_attempts;
  auto done = [&](bool ok)
  {
    if (ok)
      ++stats.rebase_binds;
    return ok;
  };
  std::optional<trex::ssa::Variable> param_ssa = ssa_var_of(types, callee_func, *param);
  if (!param_ssa.has_value())
    return false;

  std::optional<Index> base_index = types.get_type_index(field_base->base);
  std::optional<Index> param_index = types.get_type_index(*param_ssa);
  if (!base_index.has_value() || !param_index.has_value())
    return false;
  const StructuralType* base_rec = types.get_type_from_index(*base_index);
  const StructuralType* param_rec = types.get_type_from_index(*param_index);
  if (base_rec == nullptr || param_rec == nullptr)
    return false;
  if (!base_rec->pointer_to.has_value() || !param_rec->pointer_to.has_value())
    return false;

  const Index base_pointee = *base_rec->pointer_to;
  const Index callee_pointee = *param_rec->pointer_to;
  // The field's offset inside the object: what the SSA trace found, plus the constant of a
  // scattered argument (`p + 32`).
  const int64_t field_offset = field_base->offset
                               + (extra_offset.has_value() ? (int64_t)*extra_offset : 0);
  // An argument that points *before* the base object names no field of it: the offset is
  // negative, and casting it to unsigned would put the member at an offset of ~2^64.
  if ( field_offset < 0 )
    return false;
  const uint64_t offset = (uint64_t)field_offset;
  if (types.types.index_eq(base_pointee, callee_pointee)
      && types.types.index_eq(*base_index, *param_index))
    return done(true);

  // The size of the object the callee's parameter points at: the extent of the callee's own
  // aggregate (`std::string` is 32 bytes, `std::map` 16, `std::vector` 24). It is what sizes the
  // member in the caller's aggregate.
  size_t callee_extent = 0;
  {
    // The callee's own aggregate: first the per-function one (before propagation merged the
    // callee with its callers), then the final one.
    const AggregateTypes *sources[2] = { pre_aggregates, aggregates };
    for (const AggregateTypes *source : sources) {
      if ( callee_extent > 0 || source == nullptr || source->colocated == nullptr )
        continue;
      std::optional<trex::ssa::Variable> callee_base;
      std::optional<std::vector<trex::ssa::Variable>> versions =
        types.ssa->get_all_matching_variables_for(*param, callee_func);
      const std::optional<Index> param_type = types.get_type_index(*param_ssa);
      if (versions.has_value()) {
        std::optional<trex::ssa::Variable> fallback_base;
        for (const trex::ssa::Variable &version : *versions) {
          if (source->constraints.get(version) == nullptr)
            continue;
          if (!fallback_base.has_value())
            fallback_base = version;
          // The parameter's own version is the base pointer the callee dereferences; the other
          // versions of the same register are locals that point at unrelated objects.
          const std::optional<Index> version_type = types.get_type_index(version);
          if (param_type.has_value() && version_type.has_value()
              && types.types.index_eq(*param_type, *version_type)) {
            callee_base = version;
            break;
          }
        }
        if (!callee_base.has_value())
          callee_base = fallback_base;
      }
      if (!callee_base.has_value())
        continue;
      // Per offset, the smallest size ever observed for a value there is the consistent reading:
      // a wider observation is usually a merged type, not a bigger field.
      std::map<uint64_t, size_t> smallest_at_offset;
      for (const std::pair<const Constraint, unordered::UnorderedSet<size_t>> &entry :
           source->colocated->constraints.iter()) {
        if (entry.first.kind != Constraint::Kind::OffsetDeref)
          continue;
        if (entry.first.base_ptr != *callee_base || entry.first.offset < 0)
          continue;
        const StructuralType *value_type = types.get_type_of(entry.first.t);
        if (value_type == nullptr)
          continue;
        const std::optional<size_t> size = value_type->observed_size();
        if (!size.has_value() || *size == 0)
          continue;
        const uint64_t offset = (uint64_t)entry.first.offset;
        const auto it = smallest_at_offset.find(offset);
        if (it == smallest_at_offset.end() || *size < it->second)
          smallest_at_offset[offset] = *size;
      }
      for (const std::pair<const uint64_t, size_t> &entry : smallest_at_offset) {
        const size_t end = entry.first + entry.second;
        if (end > callee_extent)
          callee_extent = end;
      }
      if (callee_extent == 0) {
        const AggrType *aggr = source->constraints.get(*callee_base);
        if (aggr != nullptr)
          callee_extent = aggr->total_size();
      }
    }
  }

  if (offset == 0) {
    // The argument is the aggregate itself (the member at offset 0). The caller's value and the
    // callee's parameter are the same object, so the callee shares the caller's type - but the
    // callee's view of the object's *inside* is the nested object's internals and is not merged
    // into the caller's layout.
    const StructuralType *callee_pointee_type = types.get_type_from_index(callee_pointee);
    const bool callee_sees_inside =
      callee_pointee_type != nullptr && !callee_pointee_type->colocated_struct_fields.empty();
    if (aggregates != nullptr && callee_extent > 0) {
      // The head holds the value at offset 0, so its size is the size of the nested object. It can
      // never be bigger than the slot the caller's own first member leaves for it: a head that
      // reaches past the next member would leave the aggregate's tail uncovered.
      size_t slot = callee_extent;
      if (!base_rec->colocated_struct_fields.empty())
        slot = std::min(slot, (size_t)base_rec->colocated_struct_fields.begin()->first);
      StructuralType &head = types.types.get_mut(base_pointee);
      if (!head.upper_bound_size.has_value() || *head.upper_bound_size < slot)
        head.upper_bound_size = slot;
    }
    if (callee_sees_inside) {
      // The callee works on the same object as the caller, so its parameter shares the caller's
      // type. The callee's *view* of the object's inside is the nested object's internals: those
      // fields are not members of the caller's aggregate, so they are dropped from its layout.
      // A field the caller has on its own (a different type at the same offset) is kept.
      {
        const StructuralType *caller_type = types.get_type_from_index(base_pointee);
        if (caller_type != nullptr) {
          std::vector<uint64_t> nested;
          for (const std::pair<const uint64_t, Index> &field :
               callee_pointee_type->colocated_struct_fields) {
            const auto parent_field = caller_type->colocated_struct_fields.find(field.first);
            if (parent_field == caller_type->colocated_struct_fields.end())
              continue;
            if (types.types.index_eq(parent_field->second, field.second))
              nested.push_back(field.first);
          }
          StructuralType &caller = types.types.get_mut(base_pointee);
          for (uint64_t offset : nested)
            caller.colocated_struct_fields.erase(offset);
        }
      }
      types.type_map[*param_ssa] = *base_index;
      return done(true);
    }
    return false;
  }

  const StructuralType* parent = types.get_type_from_index(base_pointee);
  if (parent == nullptr)
    return false;

  if (callee_extent > 0) {
    // The member is a nested object: it is represented by its size, and the callee's own type
    // keeps the member's internal layout.
    StructuralType blob;
    blob.upper_bound_size = callee_extent;
    const Index field_type = types.types.insert(blob);
    types.types.get_mut(base_pointee).colocated_struct_fields[offset] = field_type;
    return done(true);
  }

  const auto existing = parent->colocated_struct_fields.find(offset);
  if (existing != parent->colocated_struct_fields.end())
  {
    return done(join_layout_aware(types, existing->second, callee_pointee, closure_stats));
  }

  // Copy the helper pointee into a fresh field type owned by the parent's aggregate. The field is
  // then joined with any later helper layout for the same offset. No overlap check here: the
  // helper type is itself a partial view of a larger object and its observed extent routinely
  // reaches past the parent's next field.
  const StructuralType* source = types.get_type_from_index(callee_pointee);
  if (source == nullptr)
    return false;
  const Index field_type = types.types.insert(*source);
  types.types.get_mut(base_pointee).colocated_struct_fields[offset] = field_type;
  return done(true);
}

/// The type index of the IL variable `var` inside function `func`, if the
/// analysis gave it one.
std::optional<Index>
index_of(const StructuralTypes& types,
         size_t func,
         const trex::Variable& var,
         Stats& stats)
{
  std::optional<trex::ssa::Variable> sv = ssa_var_of(types, func, var);
  if (sv.has_value())
    return types.get_type_index(*sv);
  ++stats.missing_values;
  return std::nullopt;
}

/// Join the types of two caller/callee values. Returns false when either side
/// has no type yet.
bool
bind_values(StructuralTypes& types,
            size_t a_func,
            const std::optional<trex::Variable>& a,
            size_t b_func,
            const std::optional<trex::Variable>& b,
            bool layout_aware,
            Stats& stats,
            ClosureStats* closure_stats)
{
  if (!a.has_value() || !b.has_value())
    return false;
  std::optional<Index> ia = index_of(types, a_func, *a, stats);
  std::optional<Index> ib = index_of(types, b_func, *b, stats);
  if (!ia.has_value() || !ib.has_value())
    return false;
  if (layout_aware)
    return join_layout_aware(types, *ia, *ib, closure_stats);
  types.types.join(*ia, *ib);
  return types.types.index_eq(*ia, *ib);
}

/// `param` is a pointer that points at `pointee` (an argument was passed by
/// address). Expressed as the analysis' own dereference constraint, which
/// merges the pointee of the parameter's type with the addressed variable's
/// type and marks the parameter as a pointer.
bool
bind_pointee(StructuralTypes& types,
             size_t callee_func,
             const std::optional<trex::Variable>& param,
             size_t caller_func,
             const std::optional<trex::Variable>& pointee,
             Stats& stats)
{
  if (!param.has_value() || !pointee.has_value() || types.ssa == nullptr)
    return false;
  std::optional<trex::ssa::Variable> p = ssa_var_of(types, callee_func, *param);
  std::optional<trex::ssa::Variable> q =
    ssa_var_of(types, caller_func, *pointee);
  if (!p.has_value() || !q.has_value()) {
    ++stats.missing_values;
    return false;
  }
  const size_t pointer_size = types.ssa->program->pointer_size;
  const std::optional<size_t> pointee_size = pointee->try_size();
  if (pointer_size == 0 || !pointee_size.has_value() || *pointee_size == 0) {
    ++stats.missing_values;
    return false;
  }
  types.capability_deref(*p, pointer_size, *q, *pointee_size);
  return true;
}

} // namespace

void
propagate(StructuralTypes& types,
          const std::vector<FunctionInterface>& interfaces,
          const std::vector<CallSite>& sites,
          bool aggregate_sites,
          bool layout_aware,
          Stats& stats,
          ClosureStats* closure_stats)
{
  std::map<size_t, const FunctionInterface*> iface_by_func;
  for (const FunctionInterface& fi : interfaces)
    iface_by_func[fi.func] = &fi;

  // ----------------------------------------------------------------
  // argument/parameter/return edges
  for (const CallSite& s : sites) {
    // Unresolved indirect call: nothing to bind against. This is the
    // "controllable non-conservativeness" the paper mentions - the caller keeps
    // its own type instead of being merged with every possible callee.
    if (s.callee_ea == kNoAddress) {
      ++stats.unresolved;
      continue;
    }
    ++stats.sites;

    if (!s.callee_func.has_value())
      continue;
    std::map<size_t, const FunctionInterface*>::const_iterator it =
      iface_by_func.find(*s.callee_func);
    if (it == iface_by_func.end())
      continue;
    const FunctionInterface& fi = *it->second;

    const size_t n = std::min(s.args.size(), fi.params.size());
    for (size_t i = 0; i < n; ++i) {
      // A plain value argument joins with the parameter; an argument passed by
      // address makes the parameter a pointer to the addressed variable instead
      // (see `CallSite::arg_pointees`).
      bool bound = false;
      if (s.args[i].has_value())
        bound = bind_rebased_field(types, s.caller, *s.args[i], *s.callee_func,
                                   fi.params[i], i,
                                   i < s.arg_offsets.size() ? s.arg_offsets[i]
                                                            : std::optional<uint64_t>(),
                                   /*aggregates=*/nullptr, /*pre_aggregates=*/nullptr, stats,
                                   closure_stats);
      if (!bound)
        bound = bind_values(types, s.caller, s.args[i], *s.callee_func, fi.params[i],
                            layout_aware, stats, closure_stats);
      if (bound)
        ++stats.param_binds;
      else if (i < s.arg_pointees.size() && bind_pointee(types,
                                                         *s.callee_func,
                                                         fi.params[i],
                                                         s.caller,
                                                         s.arg_pointees[i],
                                                         stats))
        ++stats.param_binds;
    }
    if (bind_values(types, s.caller, s.result, *s.callee_func, fi.result,
                    layout_aware, stats, closure_stats))
      ++stats.result_binds;
  }

  // ---------------------------------------------------------------- cross-site
  // aggregation Every value handed to (or returned by) the same callee is one
  // type: a `void*` seen as two different struct pointers through the same
  // function becomes the union of both behaviors. This also covers callees
  // whose body was never lifted (libc imports, external stubs).
  if (!aggregate_sites)
    return;

  std::map<uint64_t, std::vector<const CallSite*>> by_callee;
  for (const CallSite& s : sites) {
    if (s.callee_ea != kNoAddress)
      by_callee[s.callee_ea].push_back(&s);
  }

  for (const std::pair<const uint64_t, std::vector<const CallSite*>>& group :
       by_callee) {
    const std::vector<const CallSite*>& v = group.second;
    if (v.size() < 2)
      continue;
    const CallSite* first = v[0];
    for (size_t j = 1; j < v.size(); ++j) {
      const CallSite* other = v[j];
      const size_t n = std::min(first->args.size(), other->args.size());
      for (size_t i = 0; i < n; ++i) {
        // Cross-site merging unions the objects that reached the same callee; the layout-aware
        // join keeps the partial field sets of both sides instead of dropping them.
        if (bind_values(types,
                        first->caller,
                        first->args[i],
                        other->caller,
                        other->args[i],
                        layout_aware,
                        stats,
                        closure_stats))
          ++stats.site_groups;
        else if (i < first->arg_pointees.size()) {
          // Both sites pass an address: joining the two addressed variables
          // directly is what turns "a different object at each call site" into
          // one precise union of behaviors.
          if (bind_values(types,
                          first->caller,
                          first->arg_pointees[i],
                          other->caller,
                          i < other->arg_pointees.size()
                            ? other->arg_pointees[i]
                            : std::optional<trex::Variable>(),
                          /*layout_aware=*/layout_aware,
                          stats,
                          closure_stats))
            ++stats.site_groups;
        }
      }
      if (bind_values(types,
                      first->caller,
                      first->result,
                      other->caller,
                      other->result,
                      /*layout_aware=*/layout_aware,
                      stats,
                      closure_stats))
        ++stats.site_groups;
    }
  }
}

/// Rebase field-address arguments against the final aggregate types. The pre-propagation pass
/// runs before aggregate analysis, when helper parameter pointees may still be empty; this pass
/// runs after it, so every helper layout is available and can be attached to `p + offset`.
void
rebase_field_arguments(StructuralTypes& types,
                       const std::vector<FunctionInterface>& interfaces,
                       const std::vector<CallSite>& sites,
                       const AggregateTypes *aggregates,
                       const AggregateTypes *pre_aggregates,
                       Stats& stats,
                       ClosureStats* closure_stats)
{
  std::map<size_t, const FunctionInterface*> iface_by_func;
  for (const FunctionInterface& fi : interfaces)
    iface_by_func[fi.func] = &fi;
  for (const CallSite& site : sites) {
    if (site.callee_ea == kNoAddress || !site.callee_func.has_value())
      continue;
    std::map<size_t, const FunctionInterface*>::const_iterator it =
      iface_by_func.find(*site.callee_func);
    if (it == iface_by_func.end())
      continue;
    const FunctionInterface& iface = *it->second;
    const size_t count = std::min(site.args.size(), iface.params.size());
    for (size_t i = 0; i < count; ++i) {
      if (site.args[i].has_value()) {
        bind_rebased_field(types, site.caller, *site.args[i], *site.callee_func,
                           iface.params[i], i,
                           i < site.arg_offsets.size() ? site.arg_offsets[i]
                                                       : std::optional<uint64_t>(),
                           aggregates, pre_aggregates, stats, closure_stats);
      }
    }
  }
}

InterprocResult
run_trex_pipeline_interproc(const std::shared_ptr<const trex::Program>& program,
                            const std::optional<trex::ILVariableMap>& vars,
                            const std::vector<FunctionInterface>& interfaces,
                            const std::vector<CallSite>& sites,
                            bool aggregate_sites,
                            bool global_closure,
                            Stats& stats,
                            ClosureStats* closure_stats)
{
  InterprocResult out;

  // ---------------------------------------------------------------- structural
  // inference
  StructuralTypes types = infer_structural_types(program);
  ClosureStats closure;
  AggregateTypes pre_aggregate;   // the per-function aggregates, before propagation merges them

  // Materialize aggregate fields before propagation. The helper-side layouts (`std::string`
  // assignment, map insertion, ...) are only visible after the co-location/aggregate phase; the
  // field-address rebasing in `propagate` can then copy those layouts onto the caller's parent
  // aggregate at `p + offset`. The final aggregate phase still runs on the merged types below.
  if (config().enable_colocation_analysis) {
    try {
      std::shared_ptr<StructuralTypes> inferred =
        std::make_shared<StructuralTypes>(types.deep_clone());
      std::shared_ptr<CoLocated> colocated =
        std::make_shared<CoLocated>(CoLocated::analyze(inferred));
      AggregateTypes aggregate = AggregateTypes::analyze(colocated);
      // The per-function aggregates describe each callee's own object, before propagation merged
      // them with their callers. Their sizes are what sizes a member in the caller's aggregate.
      pre_aggregate = aggregate;
      types = aggregate.to_structural_types();
    } catch (...) {
      // Keep the structural-only types; propagation and the final aggregate phase still run.
    }
  }

  const size_t pointer_size =
    types.ssa != nullptr ? types.ssa->program->pointer_size : 0;

  // Propagate on a clone: if a join trips one of the container's invariants,
  // the run falls back to the per-function types instead of half-merged ones.
  // `deep_clone` keeps the shared `ssa` object, so the SSA-variable lookups
  // above stay valid.
  StructuralTypes merged = types.deep_clone();
  bool propagated = true;
  try {
    // Always use the layout-aware join here: STL objects are observed piecemeal through
    // out-of-line helpers, and the plain join would discard both partial field maps as soon as
    // their offset sequences differ. The graph closure is a separate, opt-in phase.
    propagate(merged, interfaces, sites, aggregate_sites,
              /*layout_aware=*/true, stats, &closure);
  } catch (...) {
    propagated = false;
    stats = Stats{};
    closure = ClosureStats{};
  }
  out.propagated = propagated;
  out.stats = stats;

  // ---------------------------------------------------------------- closure
  // The pairwise joins above already use the layout-aware join when the toggle
  // is on, so partial fields survive the first phase. The graph pass then
  // closes classes that no direct call edge links.
  std::shared_ptr<StructuralTypes> use;
  bool closure_ran = false;
  if (propagated && global_closure) {
    std::optional<StructuralTypes> fallback;
    try {
      fallback = merged.deep_clone();
      std::shared_ptr<StructuralTypes> closed =
        std::make_shared<StructuralTypes>(std::move(merged));
      CoLocated probe = CoLocated::analyze(closed);
      run_global_closure(*closed, interfaces, sites, probe, pointer_size,
                         aggregate_sites, closure);
      closure_ran = true;
      use = std::move(closed);
    } catch (...) {
      use = fallback.has_value()
        ? std::make_shared<StructuralTypes>(std::move(*fallback))
        : std::make_shared<StructuralTypes>(types.deep_clone());
      closure = ClosureStats{};
      closure_ran = false;
    }
  } else if (propagated) {
    use = std::make_shared<StructuralTypes>(std::move(merged));
  } else {
    // `merged` may be partially mutated after an aborted propagation.
    use = std::make_shared<StructuralTypes>(types.deep_clone());
  }
  out.closure_ran = closure_ran;
  out.closure_stats = closure;

  // ---------------------------------------------------------------- colocation
  // + aggregates
  std::shared_ptr<StructuralTypes> structured;
  AggregateTypes aggregate;
  if (config().enable_colocation_analysis) {
    // Re-run the analysis after a closure: the probe's constraints were built
    // from the pre-join types and are stale once classes have merged.
    std::shared_ptr<CoLocated> colocated =
      std::make_shared<CoLocated>(CoLocated::analyze(use));
    aggregate = AggregateTypes::analyze(colocated);
    structured =
      std::make_shared<StructuralTypes>(aggregate.to_structural_types());
    out.pipeline.colocation_analysis_ran = true;
  } else {
    structured = use;
  }
  out.pipeline.structured_types = structured;

  // The aggregate phase materializes the helper-side layouts and their sizes; attach them to
  // their parent aggregates now, so `p->field` gets a recovered field (and a size) even when the
  // only access was inside an out-of-line helper.
  rebase_field_arguments(*structured, interfaces, sites, &aggregate, &pre_aggregate,
                         stats, &closure);
  // The rebase counted into the caller's stats and into the closure's; refresh the copies so
  // they carry the final pass' numbers too.
  out.stats = stats;
  out.closure_stats = closure;
  if (closure_stats != nullptr)
    *closure_stats = closure;

  // ----------------------------------------------------------------
  // serialization
  SerializableStructuralTypes<ExternalVariable> serializable =
    serialize_structural_types(*structured, vars);

  if (config().enable_type_rounding)
    round_up_to_c_types(serializable.types_mut());

  out.pipeline.structural_text = serializable.serialize();

  // The C-like text is printed from the same (possibly rounded) types.
  PrintableCTypes<ExternalVariable> printer(serializable);
  out.pipeline.c_like_text = printer.to_string();

  out.pipeline.types = std::move(serializable);
  return out;
}

} // namespace trex::interproc
