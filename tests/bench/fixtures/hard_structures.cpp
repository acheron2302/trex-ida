// Accuracy corpus for tests/bench/run_bench.py.
//
// The exports give IDA names but carry no type information: every `use_*` writes through all of
// its parameter's fields, so the microcode has to constrain the offsets the ground-truth dump
// reads from the matching PDB. The C++ containers are deliberate: std::string, std::map,
// std::vector, std::list, std::shared_ptr and std::optional exercise the MSVC STL layouts that a
// C-only corpus never reaches, and the inheritance/union/array/function-pointer cases cover the
// shapes that are easy to over-unify.

#include <cstdint>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

struct Inner
{
  int32_t a;
  double b;
};

struct Nested
{
  Inner inner;
  Inner* ptr;
  int32_t values[4];
};

struct WithString
{
  std::string name;
  int32_t id;
};

struct WithMap
{
  std::map<int32_t, Inner> index;
  int32_t id;
};

struct WithVector
{
  std::vector<Inner> items;
  int32_t id;
};

struct WithList
{
  std::list<Inner> items;
  int32_t id;
};

struct WithShared
{
  std::shared_ptr<Inner> ptr;
  int32_t id;
};

struct Base
{
  virtual ~Base() = default;
  int32_t base;
};

struct Derived : Base
{
  Inner inner;
  std::string name;
};

struct Hard
{
  std::string name;
  std::map<int32_t, Inner> index;
  std::vector<Inner> items;
  std::list<Inner> list;
  std::shared_ptr<Inner> shared;
  std::optional<Inner> maybe;
  Inner nested;
  Inner* nested_ptr;
  int32_t array[8];
  union
  {
    int32_t i;
    float f;
  } u;
  void (*callback)(int32_t);
};

namespace {

void callback_impl(int32_t v)
{
  (void)v;
}

} // namespace

extern "C" {

__declspec(dllexport) __declspec(noinline) void use_inner(Inner* p)
{
  p->a = 1;
  p->b = 2.0;
}

__declspec(dllexport) __declspec(noinline) void use_nested(Nested* p)
{
  p->inner.a = 3;
  p->inner.b = 4.0;
  p->ptr = &p->inner;
  p->ptr->a = 5;
  p->values[0] = 6;
  p->values[1] = 7;
  p->values[2] = 8;
  p->values[3] = 9;
}

__declspec(dllexport) __declspec(noinline) void use_string(WithString* p)
{
  p->name = "with_string";
  p->id = 10;
}

__declspec(dllexport) __declspec(noinline) void use_map(WithMap* p)
{
  p->index[11] = Inner{ 12, 13.0 };
  p->id = 14;
}

__declspec(dllexport) __declspec(noinline) void use_vector(WithVector* p)
{
  p->items.push_back(Inner{ 15, 16.0 });
  p->items.push_back(Inner{ 17, 18.0 });
  p->id = 19;
}

__declspec(dllexport) __declspec(noinline) void use_list(WithList* p)
{
  p->items.push_back(Inner{ 20, 21.0 });
  p->items.push_back(Inner{ 22, 23.0 });
  p->id = 24;
}

__declspec(dllexport) __declspec(noinline) void use_shared(WithShared* p)
{
  p->ptr = std::make_shared<Inner>(Inner{ 25, 26.0 });
  p->ptr->a = 27;
  p->id = 28;
}

__declspec(dllexport) __declspec(noinline) void use_derived(Derived* p)
{
  p->base = 29;
  p->inner.a = 30;
  p->inner.b = 31.0;
  p->name = "derived";
  // Virtual destructor call through a Base pointer: keeps the vtable (and the class's
  // inheritance edge) referenced in the machine code the analysis sees.
  Derived* heap = new Derived(*p);
  Base* base = heap;
  delete base;
}

__declspec(dllexport) __declspec(noinline) void use_hard(Hard* p)
{
  p->name = "hard";
  p->index[32] = Inner{ 33, 34.0 };
  p->items.push_back(Inner{ 35, 36.0 });
  p->list.push_back(Inner{ 37, 38.0 });
  p->shared = std::make_shared<Inner>(Inner{ 39, 40.0 });
  p->shared->a = 41;
  p->maybe = Inner{ 42, 43.0 };
  p->nested.a = 44;
  p->nested.b = 45.0;
  p->nested_ptr = &p->nested;
  p->nested_ptr->a = 46;
  for ( int32_t i = 0; i < 8; ++i )
    p->array[i] = 47 + i;
  p->u.i = 55;
  p->callback = &callback_impl;
  p->callback(56);
}

__declspec(dllexport) __declspec(noinline) int bench_entry()
{
  Inner inner{ 1, 2.0 };
  Nested nested{ inner, &inner, { 3, 4, 5, 6 } };
  WithString with_string;
  with_string.name = "seed";
  with_string.id = 7;
  WithMap with_map;
  with_map.index[8] = Inner{ 9, 10.0 };
  with_map.id = 11;
  WithVector with_vector;
  with_vector.items.push_back(Inner{ 12, 13.0 });
  with_vector.id = 14;
  WithList with_list;
  with_list.items.push_back(Inner{ 15, 16.0 });
  with_list.id = 17;
  WithShared with_shared;
  with_shared.ptr = std::make_shared<Inner>(Inner{ 18, 19.0 });
  with_shared.id = 20;
  Derived derived;
  derived.base = 21;
  derived.inner = Inner{ 22, 23.0 };
  derived.name = "seed";
  Hard hard;
  hard.name = "seed";
  hard.index[24] = Inner{ 25, 26.0 };
  hard.items.push_back(Inner{ 27, 28.0 });
  hard.list.push_back(Inner{ 29, 30.0 });
  hard.shared = std::make_shared<Inner>(Inner{ 31, 32.0 });
  hard.maybe = Inner{ 33, 34.0 };
  hard.nested = Inner{ 35, 36.0 };
  hard.nested_ptr = &hard.nested;
  for ( int32_t i = 0; i < 8; ++i )
    hard.array[i] = 37 + i;
  hard.u.i = 45;
  hard.callback = &callback_impl;

  use_inner(&inner);
  use_nested(&nested);
  use_string(&with_string);
  use_map(&with_map);
  use_vector(&with_vector);
  use_list(&with_list);
  use_shared(&with_shared);
  use_derived(&derived);
  use_hard(&hard);

  int32_t checksum = inner.a + (int32_t)inner.b;
  checksum += nested.inner.a + nested.values[3] + nested.ptr->a;
  checksum += (int32_t)with_string.name.size() + with_string.id;
  checksum += with_map.index.begin()->second.a + with_map.id;
  checksum += with_vector.items.front().a + with_vector.id;
  checksum += with_list.items.front().a + with_list.id;
  checksum += with_shared.ptr->a + with_shared.id;
  checksum += derived.base + derived.inner.a + (int32_t)derived.name.size();
  checksum += hard.name.empty() ? 0 : (int32_t)hard.name.size();
  checksum += hard.index.begin()->second.a;
  checksum += hard.items.front().a + hard.list.front().a;
  checksum += hard.shared->a;
  checksum += hard.maybe.has_value() ? hard.maybe->a : 0;
  checksum += hard.nested.a + hard.nested_ptr->a;
  for ( int32_t i = 0; i < 8; ++i )
    checksum += hard.array[i];
  checksum += hard.u.i;
  int32_t callback_result = 0;
  void (*saved_callback)(int32_t) = hard.callback;
  hard.callback = &callback_impl;
  hard.callback(callback_result);
  hard.callback = saved_callback;
  return checksum;
}

} // extern "C"

int main()
{
  return bench_entry();
}
