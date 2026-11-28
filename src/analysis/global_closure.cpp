// Global layout closure - see analysis/global_closure.hpp.
//
// The graph is intentionally small and bounded: direct REF edges from resolved call sites (and
// same-callee site aggregation), plus DEREF edges from constant-offset co-location constraints.
// Traversal carries a stack of pending field offsets; a node is a merge candidate only when it is
// reached with an empty stack, i.e. the path has consumed every offset it pushed. The merge itself
// is delegated to `join_layout_aware`, which is also what makes pairwise propagation preserve
// partial layouts when the toggle is on.

#include <analysis/global_closure.hpp>

#include <algorithm>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include <trex/starts_at_analysis.hpp>
#include <trex/structural.hpp>

namespace trex::interproc {

namespace {

using ::trex::Index;
using ::trex::StructuralType;
using ::trex::StructuralTypes;

constexpr size_t kMaxStackDepth = 10;
constexpr size_t kMaxSteps = 10;
constexpr size_t kMaxVisitsPerNode = 50;
constexpr size_t kMaxDegree = 50;
constexpr size_t kMaxIterations = 10000;
constexpr size_t kMaxJoinDepth = 32;

struct Edge
{
  size_t other = 0;
  int64_t offset = 0;
  bool deref = false;
};

struct Node
{
  std::vector<Edge> incoming;
  std::vector<Edge> outgoing;

  size_t degree() const { return incoming.size() + outgoing.size(); }
};

class DisjointSet
{
public:
  size_t add()
  {
    const size_t index = parent_.size();
    parent_.push_back(index);
    size_.push_back(1);
    return index;
  }

  size_t root(size_t x)
  {
    while ( parent_[x] != x )
    {
      parent_[x] = parent_[parent_[x]];
      x = parent_[x];
    }
    return x;
  }

  void unite(size_t a, size_t b)
  {
    a = root(a);
    b = root(b);
    if ( a == b )
      return;
    if ( size_[a] < size_[b] )
      std::swap(a, b);
    parent_[b] = a;
    size_[a] += size_[b];
  }

private:
  std::vector<size_t> parent_;
  std::vector<size_t> size_;
};

std::optional<trex::ssa::Variable>
resolve_il_variable(const StructuralTypes& types, size_t func, const trex::Variable& var)
{
  if ( types.ssa == nullptr )
    return std::nullopt;
  std::optional<std::vector<trex::ssa::Variable>> matching =
    types.ssa->get_first_matching_variables_for(var, func);
  if ( !matching.has_value() )
    return std::nullopt;
  for ( const trex::ssa::Variable& candidate : *matching )
  {
    if ( candidate.kind == trex::ssa::Variable::Kind::Variable )
      return candidate;
  }
  return std::nullopt;
}

Index canonicalize(StructuralTypes& types, Index index)
{
  Index out = index;
  out.idx = types.types.get_obj_index(index);
  return out;
}

std::optional<size_t> field_size(StructuralTypes& types, Index field)
{
  const StructuralType* type = types.get_type_from_index(field);
  if ( type == nullptr )
    return std::nullopt;
  return type->observed_size();
}

void note_merge(ClosureStats* stats)
{
  if ( stats != nullptr )
    ++stats->merges;
}

void note_reject(ClosureStats* stats)
{
  if ( stats != nullptr )
    ++stats->rejected;
}

bool join_layout_aware_impl(StructuralTypes& types,
                            Index a,
                            Index b,
                            std::set<std::pair<size_t, size_t>>& visited,
                            size_t depth,
                            ClosureStats* stats)
{
  Index ca = canonicalize(types, a);
  Index cb = canonicalize(types, b);
  if ( ca.idx == cb.idx )
    return true;
  const std::pair<size_t, size_t> pair = std::minmax(ca.idx, cb.idx);
  if ( !visited.insert(pair).second )
    return true;
  if ( depth > kMaxJoinDepth )
    return true;

  const StructuralType* ta = types.get_type_from_index(ca);
  const StructuralType* tb = types.get_type_from_index(cb);
  if ( ta == nullptr || tb == nullptr )
  {
    note_reject(stats);
    return false;
  }
  StructuralType before_a = *ta;
  StructuralType before_b = *tb;

  // Preserve nested partial layouts first: pointees and fields that both sides already know.
  if ( before_a.pointer_to.has_value() && before_b.pointer_to.has_value() )
  {
    if ( !join_layout_aware_impl(types, *before_a.pointer_to, *before_b.pointer_to,
                                 visited, depth + 1, stats) )
      return false;
  }
  if ( !before_a.colocated_struct_fields.empty()
       && !before_b.colocated_struct_fields.empty() )
  {
    for ( const std::pair<const uint64_t, Index>& entry : before_a.colocated_struct_fields )
    {
      const auto other = before_b.colocated_struct_fields.find(entry.first);
      if ( other == before_b.colocated_struct_fields.end() )
        continue;
      if ( !join_layout_aware_impl(types, entry.second, other->second, visited, depth + 1, stats) )
        return false;
    }
  }

  // Recursive joins may have merged either endpoint; re-canonicalize before touching them.
  ca = canonicalize(types, ca);
  cb = canonicalize(types, cb);
  if ( ca.idx == cb.idx )
    return true;

  ta = types.get_type_from_index(ca);
  tb = types.get_type_from_index(cb);
  if ( ta == nullptr || tb == nullptr )
  {
    note_reject(stats);
    return false;
  }
  StructuralType after_a = *ta;
  StructuralType after_b = *tb;

  std::map<uint64_t, Index> fields = after_a.colocated_struct_fields;
  for ( const std::pair<const uint64_t, Index>& entry : after_b.colocated_struct_fields )
    fields.emplace(entry.first, entry.second);

  // A self-referential pointer with no fields (`void*`-like, including the 8-byte `memmove`
  // attractor) carries no layout information. Joining it into a precise partial aggregate only
  // merges unrelated call sites and produces the huge over-unified types the benchmark reports,
  // so keep the precise side separate.
  auto is_generic_self_pointer = [&](const StructuralType& type, Index index)
  {
    // A self-pointer with no fields is a `void*`-like value. A self-pointer with colocated
    // fields is a genuine recursive aggregate whose first member points at itself.
    return type.pointer_to.has_value() && type.colocated_struct_fields.empty()
        && types.types.index_eq(*type.pointer_to, index);
  };
  if ( is_generic_self_pointer(after_a, ca) != is_generic_self_pointer(after_b, cb) )
  {
    note_reject(stats);
    return false;
  }

  std::vector<std::pair<uint64_t, Index>> sorted(fields.begin(), fields.end());
  for ( size_t i = 0; i + 1 < sorted.size(); ++i )
  {
    const std::optional<size_t> size = field_size(types, sorted[i].second);
    if ( size.has_value() && sorted[i].first + *size > sorted[i + 1].first )
    {
      note_reject(stats);
      return false;
    }
  }

  // Both sides keep every field: the join below pairs fields at equal offsets, so the missing
  // entries have to be copied across first.
  if ( !after_a.colocated_struct_fields.empty() && !after_b.colocated_struct_fields.empty() )
  {
    for ( const std::pair<const uint64_t, Index>& entry : after_b.colocated_struct_fields )
    {
      if ( !after_a.colocated_struct_fields.contains(entry.first) )
        types.types.get_mut(ca).colocated_struct_fields[entry.first] = entry.second;
    }
    for ( const std::pair<const uint64_t, Index>& entry : after_a.colocated_struct_fields )
    {
      if ( !after_b.colocated_struct_fields.contains(entry.first) )
        types.types.get_mut(cb).colocated_struct_fields[entry.first] = entry.second;
    }
  }

  types.types.join(ca, cb);
  // The upstream join takes the *minimum* of the two upper bounds. For an aggregate head that
  // is wrong: the head of the larger observation is the larger object, and taking the minimum
  // shrinks a `std::map` (16 bytes) to the size of the generic pointer it was merged with.
  if ( after_a.upper_bound_size.has_value() && after_b.upper_bound_size.has_value() )
    types.types.get_mut(ca).upper_bound_size =
      std::max(*after_a.upper_bound_size, *after_b.upper_bound_size);
  if ( !types.types.index_eq(ca, cb) )
  {
    note_reject(stats);
    return false;
  }
  note_merge(stats);
  return true;
}

} // namespace

bool join_layout_aware(StructuralTypes& types, Index a, Index b, ClosureStats* stats)
{
  std::set<std::pair<size_t, size_t>> visited;
  return join_layout_aware_impl(types, a, b, visited, 0, stats);
}

void run_global_closure(StructuralTypes& types,
                        const std::vector<FunctionInterface>& interfaces,
                        const std::vector<CallSite>& sites,
                        const CoLocated& colocated,
                        size_t pointer_size,
                        bool aggregate_sites,
                        ClosureStats& stats)
{
  (void)pointer_size;

  std::map<trex::ssa::Variable, size_t> node_index;
  std::vector<trex::ssa::Variable> node_variables;
  std::vector<Node> nodes;

  auto add_node = [&](const trex::ssa::Variable& variable) -> size_t
  {
    const auto it = node_index.find(variable);
    if ( it != node_index.end() )
      return it->second;
    const size_t index = node_variables.size();
    node_index.emplace(variable, index);
    node_variables.push_back(variable);
    nodes.push_back(Node{});
    return index;
  };

  auto add_edge = [&](const trex::ssa::Variable& from,
                      const trex::ssa::Variable& to,
                      int64_t offset,
                      bool deref)
  {
    const size_t a = add_node(from);
    const size_t b = add_node(to);
    nodes[a].outgoing.push_back(Edge{ b, offset, deref });
    nodes[b].incoming.push_back(Edge{ a, offset, deref });
  };

  for ( const std::pair<const trex::ssa::Variable, Index>& entry : types.type_map )
  {
    if ( entry.first.kind == trex::ssa::Variable::Kind::Variable )
      add_node(entry.first);
  }

  std::map<size_t, const FunctionInterface*> iface_by_func;
  for ( const FunctionInterface& fi : interfaces )
    iface_by_func[fi.func] = &fi;

  auto resolve_site_value = [&](size_t func, const std::optional<trex::Variable>& value)
    -> std::optional<trex::ssa::Variable>
  {
    if ( !value.has_value() )
      return std::nullopt;
    return resolve_il_variable(types, func, *value);
  };

  // REF edges: caller argument -> callee parameter, caller result -> callee result.
  for ( const CallSite& site : sites )
  {
    if ( site.callee_ea == kNoAddress || !site.callee_func.has_value() )
      continue;
    const auto it = iface_by_func.find(*site.callee_func);
    if ( it == iface_by_func.end() )
      continue;
    const FunctionInterface& iface = *it->second;
    const size_t count = std::min(site.args.size(), iface.params.size());
    for ( size_t i = 0; i < count; ++i )
    {
      const std::optional<trex::ssa::Variable> caller =
        resolve_site_value(site.caller, site.args[i]);
      const std::optional<trex::ssa::Variable> callee =
        resolve_site_value(*site.callee_func, iface.params[i]);
      if ( !caller.has_value() || !callee.has_value() )
        continue;
      add_edge(*caller, *callee, 0, false);
      ++stats.ref_edges;
    }
    const std::optional<trex::ssa::Variable> caller_result =
      resolve_site_value(site.caller, site.result);
    const std::optional<trex::ssa::Variable> callee_result =
      resolve_site_value(*site.callee_func, iface.result);
    if ( caller_result.has_value() && callee_result.has_value() )
    {
      add_edge(*caller_result, *callee_result, 0, false);
      ++stats.ref_edges;
    }
  }

  // Same-callee site aggregation duplicates what pairwise propagation does: values passed at the
  // same argument index (and results) of one callee share a type.
  if ( aggregate_sites )
  {
    std::map<uint64_t, std::vector<const CallSite*>> by_callee;
    for ( const CallSite& site : sites )
    {
      if ( site.callee_ea != kNoAddress )
        by_callee[site.callee_ea].push_back(&site);
    }
    for ( const std::pair<const uint64_t, std::vector<const CallSite*>>& group : by_callee )
    {
      const std::vector<const CallSite*>& values = group.second;
      if ( values.size() < 2 )
        continue;
      const CallSite* first = values[0];
      for ( size_t j = 1; j < values.size(); ++j )
      {
        const CallSite* other = values[j];
        const size_t count = std::min(first->args.size(), other->args.size());
        for ( size_t i = 0; i < count; ++i )
        {
          const std::optional<trex::ssa::Variable> a =
            resolve_site_value(first->caller, first->args[i]);
          const std::optional<trex::ssa::Variable> b =
            resolve_site_value(other->caller, other->args[i]);
          if ( a.has_value() && b.has_value() )
          {
            add_edge(*a, *b, 0, false);
            ++stats.ref_edges;
          }
        }
        const std::optional<trex::ssa::Variable> a =
          resolve_site_value(first->caller, first->result);
        const std::optional<trex::ssa::Variable> b =
          resolve_site_value(other->caller, other->result);
        if ( a.has_value() && b.has_value() )
        {
          add_edge(*a, *b, 0, false);
          ++stats.ref_edges;
        }
      }
    }
  }

  // DEREF edges: the pointer variable (`base_ptr`) is the one whose structural type carries
  // `pointer_to`; `t` is the loaded/stored value. The loaded value itself is usually not a
  // pointer, so requiring `t` to have `pointer_to` would reject every ordinary field access.
  for ( const std::pair<const Constraint, unordered::UnorderedSet<size_t>>& entry :
        colocated.constraints.iter() )
  {
    const Constraint& constraint = entry.first;
    if ( constraint.kind != Constraint::Kind::OffsetDeref || constraint.offset < 0 )
      continue;
    if ( constraint.base_ptr.kind != trex::ssa::Variable::Kind::Variable
         || constraint.t.kind != trex::ssa::Variable::Kind::Variable )
      continue;
    const std::optional<Index> base_type = types.get_type_index(constraint.base_ptr);
    if ( !base_type.has_value() )
      continue;
    const StructuralType* base = types.get_type_from_index(*base_type);
    if ( base == nullptr || !base->pointer_to.has_value() )
      continue;
    add_edge(constraint.base_ptr, constraint.t, constraint.offset, true);
    ++stats.deref_edges;
  }

  stats.nodes = nodes.size();

  // ------------------------------------------------------------------ traversal
  DisjointSet dsu;
  std::vector<size_t> dsu_index(nodes.size());
  for ( size_t i = 0; i < nodes.size(); ++i )
    dsu_index[i] = dsu.add();

  std::vector<bool> assigned(nodes.size(), false);
  size_t iterations = 0;
  bool exhausted = false;

  for ( size_t start = 0; start < nodes.size() && !exhausted; ++start )
  {
    if ( assigned[start] || nodes[start].degree() == 0 )
      continue;

    struct WorkItem
    {
      std::vector<int64_t> stack;
      size_t node = 0;
      int steps = 0;
    };

    std::set<std::pair<std::vector<int64_t>, size_t>> seen;
    std::map<size_t, size_t> visits;
    std::deque<WorkItem> work;
    std::vector<size_t> group;

    work.push_back(WorkItem{ {}, start, (int)kMaxSteps });

    while ( !work.empty() && !exhausted )
    {
      if ( ++iterations > kMaxIterations )
      {
        exhausted = true;
        break;
      }
      WorkItem entry = std::move(work.front());
      work.pop_front();
      std::vector<int64_t> stack = std::move(entry.stack);
      const size_t node = entry.node;
      if ( seen.contains({ stack, node }) )
        continue;
      seen.insert({ stack, node });
      if ( ++visits[node] > kMaxVisitsPerNode )
        continue;
      const int steps = entry.steps;
      if ( stack.empty() )
        group.push_back(node);

      const bool hub = nodes[node].degree() > kMaxDegree;
      if ( hub && !nodes[node].incoming.empty() )
        ++stats.hub_skips;

      auto enqueue = [&](size_t next, std::vector<int64_t> next_stack)
      {
        if ( next_stack.size() > kMaxStackDepth )
          return;
        work.push_back(WorkItem{ std::move(next_stack), next, steps - 1 });
      };

      if ( steps > 0 )
      {
        if ( !hub )
        {
          for ( const Edge& edge : nodes[node].incoming )
          {
            std::vector<int64_t> next(stack);
            if ( edge.deref || edge.offset != 0 )
              next.push_back(edge.offset);
            enqueue(edge.other, std::move(next));
          }
        }
        for ( const Edge& edge : nodes[node].outgoing )
        {
          if ( !edge.deref && edge.offset == 0 )
          {
            enqueue(edge.other, stack);
          }
          else if ( !stack.empty() && stack.back() == edge.offset )
          {
            std::vector<int64_t> next(stack.begin(), stack.end() - 1);
            enqueue(edge.other, std::move(next));
          }
        }
      }
    }

    for ( size_t node : group )
      assigned[node] = true;
    for ( size_t i = 1; i < group.size(); ++i )
      dsu.unite(dsu_index[group[0]], dsu_index[group[i]]);
  }

  // ------------------------------------------------------------------ classes
  std::map<size_t, std::vector<size_t>> classes;
  for ( size_t i = 0; i < nodes.size(); ++i )
    classes[dsu.root(dsu_index[i])].push_back(i);
  for ( const std::pair<const size_t, std::vector<size_t>>& entry : classes )
  {
    if ( entry.second.size() > 1 )
    {
      ++stats.classes;
      stats.max_class = std::max(stats.max_class, entry.second.size());
    }
  }

  for ( const std::pair<const size_t, std::vector<size_t>>& entry : classes )
  {
    if ( entry.second.size() < 2 )
      continue;
    std::vector<Index> indices;
    std::set<size_t> seen_objects;
    for ( size_t node : entry.second )
    {
      const std::optional<Index> index = types.get_type_index(node_variables[node]);
      if ( !index.has_value() )
        continue;
      const size_t canonical = types.types.get_obj_index(*index);
      if ( !seen_objects.insert(canonical).second )
        continue;
      Index value = *index;
      value.idx = canonical;
      indices.push_back(value);
    }
    if ( indices.size() < 2 )
      continue;
    Index target = indices[0];
    for ( size_t i = 1; i < indices.size(); ++i )
    {
      target = canonicalize(types, target);
      // A class that links values of clearly different sizes is a sign that the graph connected
      // unrelated objects (a memory helper, an allocator). Merging them would over-unify, so the
      // merge is rejected when both sizes are known and differ.
      const StructuralType *target_type = types.get_type_from_index(target);
      const StructuralType *other_type = types.get_type_from_index(indices[i]);
      if ( target_type != nullptr && other_type != nullptr )
      {
        const std::optional<size_t> target_size = target_type->observed_size();
        const std::optional<size_t> other_size = other_type->observed_size();
        if ( target_size.has_value() && other_size.has_value()
             && *target_size != *other_size )
        {
          ++stats.rejected;
          continue;
        }
      }
      if ( !join_layout_aware(types, target, indices[i], &stats) )
        continue;
    }
  }
}

} // namespace trex::interproc
