#include "stl_id_detail.hpp"

#include <cctype>
#include <cstring>
#include <string>

namespace trex::interproc::detail {

namespace {

/// True when the character after `@std@@` starts a decorated function signature.
bool signature_starts_at(const std::string &n, size_t pos)
{
  if ( pos >= n.size() )
    return false;
  const char c = n[pos];
  if ( c == 'Q' || c == 'I' || c == 'U' || c == 'A' || c == 'E' )
  {
    // Member function: <access><ptr64><cv><conv>...
    return pos + 3 < n.size() && n[pos + 1] == 'E'
           && (n[pos + 2] == 'A' || n[pos + 2] == 'B' || n[pos + 2] == 'G')
           && n[pos + 3] == 'A';
  }
  if ( c == 'S' || c == 'C' || c == 'Y' )
    return pos + 1 < n.size() && n[pos + 1] == 'A';
  return false;
}

/// Position of the `@` of the function's own `@std@@` scope, or npos.
/// Nested template arguments and parameter types can contain their own `@std@@` scopes, so we
/// scan all of them and keep the last one that is followed by a decorated signature.
size_t std_scope_pos(const std::string &n, size_t min_pos)
{
  size_t best = std::string::npos;
  size_t at = n.find("@std@@", min_pos);
  while ( at != std::string::npos )
  {
    if ( signature_starts_at(n, at + 6) )
      best = at;
    at = n.find("@std@@", at + 6);
  }
  return best;
}

/// The first template argument of the region between the template name and its closing `@`.
std::string first_mangled_argument(const std::string &region)
{
  if ( region.empty() )
    return "";
  const char c = region[0];
  // Primitive codes are one character (D = char, H = int, M = float, N = double, ...).
  if ( std::strchr("CDEFGHIJKMN", c) != nullptr )
    return std::string(1, c);
  if ( c == '_' )
  {
    // Extended primitive code such as `_N` (bool), `_K` (unsigned __int64): up to the next `@`.
    const size_t at = region.find('@');
    return at == std::string::npos ? region : region.substr(0, at);
  }
  // Pointers and class types are kept as their whole written argument.
  return region;
}

} // namespace

/// Parse an MSVC mangled name (`?member@class@scope@@...` / `??0class@scope@@...`).
StlNameInfo parse_mangled(const std::string &n)
{
  StlNameInfo out;
  size_t pos = 0;
  std::string member;
  if ( n.size() >= 3 && n[0] == '?' && n[1] == '?' )
  {
    const char c = n[2];
    if ( c == '0' )
    {
      member = "ctor";
      pos = 3;
    }
    else if ( c == '1' )
    {
      member = "dtor";
      pos = 3;
    }
    else if ( c == '2' )
    {
      out.is_stl = true;
      out.member = "operator new";
      return out;
    }
    else if ( c == '3' )
    {
      out.is_stl = true;
      out.member = "operator delete";
      return out;
    }
    else if ( c == '4' )
    {
      member = "operator=";
      pos = 3;
    }
    else if ( c == '$' )
    {
      const size_t at = n.find('@', 3);
      if ( at == std::string::npos )
        return out;
      member = n.substr(3, at - 3);
      pos = at + 1;
    }
    else if ( std::isalpha((unsigned char)c) != 0 )
    {
      member = std::string("operator") + c;
      pos = 3;
    }
    else
    {
      return out;
    }
  }
  else if ( n[0] == '?' )
  {
    const size_t at = n.find('@', 1);
    if ( at == std::string::npos )
      return out;
    member = n.substr(1, at - 1);
    pos = at + 1;
  }
  else
  {
    return out;
  }

  if ( pos >= n.size() || member.empty() )
    return out;

  std::string container;
  std::string element;
  const bool is_func_template =
      n.size() >= 3 && n[0] == '?' && n[1] == '?' && n[2] == '$';
  if ( n[pos] == '?' && pos + 1 < n.size() && n[pos + 1] == '$' )
  {
    const size_t id_start = pos + 2;
    const size_t at = n.find('@', id_start);
    if ( at == std::string::npos )
      return out;
    container = n.substr(id_start, at - id_start);
    const size_t std_at = std_scope_pos(n, pos > 0 ? pos - 1 : 0);
    if ( std_at == std::string::npos || std_at <= at )
      return out;
    element = first_mangled_argument(n.substr(at + 1, std_at - (at + 1)));
  }
  else if ( is_func_template )
  {
    const size_t std_at = std_scope_pos(n, pos > 0 ? pos - 1 : 0);
    if ( std_at == std::string::npos )
      return out;
    // Member function templates are `??$member@<template args>@?$Class@<class args>@std@@...`;
    // free function templates put their template args directly before the `std` scope.
    const size_t class_at = n.find("@?$", pos);
    if ( class_at != std::string::npos && class_at < std_at )
    {
      const size_t q = class_at + 1;
      const size_t id_start = q + 2;
      const size_t at = n.find('@', id_start);
      if ( at == std::string::npos || at >= std_at )
        return out;
      container = n.substr(id_start, at - id_start);
      element = first_mangled_argument(n.substr(at + 1, std_at - (at + 1)));
    }
    out.is_stl = true;
    out.container = container;
    out.member = member;
    out.element = element;
    out.element_is_pointer = !element.empty() && element[0] == 'P';
    return out;
  }
  else
  {
    const size_t at = n.find('@', pos);
    if ( at == std::string::npos )
      return out;
    container = n.substr(pos, at - pos);
    bool valid_token = !container.empty()
                       && std::isdigit((unsigned char)container[0]) == 0;
    for ( char c : container )
    {
      if ( !is_ident_char(c) )
      {
        valid_token = false;
        break;
      }
    }
    const size_t std_at = std_scope_pos(n, pos > 0 ? pos - 1 : 0);
    if ( !valid_token )
    {
      // A function template in namespace `std` puts its template arguments before the scope
      // (`??$helper@V?$allocator@D@std@@@std@@...`); the token after the member is not a class.
      if ( std_at == std::string::npos )
        return out;
      out.is_stl = true;
      out.member = member;
      return out;
    }
    if ( std_at == std::string::npos )
      return out;
    // A free function in namespace `std` has `std` as the class token itself.
    if ( container == "std" )
      container.clear();
  }

  out.is_stl = true;
  out.container = container;
  out.member = member;
  out.element = element;
  out.element_is_pointer = !element.empty() && element[0] == 'P';
  return out;
}

} // namespace trex::interproc::detail
