#include <fstream>
#include <string>
#include <vector>

#include <ida.hpp>
#include <funcs.hpp>
#include <kernwin.hpp>
#include <loader.hpp>
#include <ida_sdk_macros.hpp>

#include "plugin_runtime.hpp"

namespace trexida::plugin {

std::vector<func_t *> all_scope_functions()
{
  std::vector<func_t *> out;
  for ( size_t i = 0, n = get_func_qty(); i < n; ++i )
  {
    func_t *f = getn_func(i);
    if ( f != nullptr && f->size() > 0 )
      out.push_back(f);
  }
  return out;
}

/// Directory that receives exported files: `$TREXIDA_OUTPUT_DIR` when set (headless runs), else
/// the directory holding the database.
std::string export_directory()
{
  qstring dir;
  if ( qgetenv("TREXIDA_OUTPUT_DIR", &dir) && !dir.empty() )
  {
    std::string d = dir.c_str();
    for ( char &c : d )
    {
      if ( c == '\\' )
        c = '/';
    }
    while ( d.size() > 1 && d.back() == '/' )
      d.pop_back();
    return d;
  }

  const char *idb = get_path(PATH_TYPE_IDB);
  std::string base = idb != nullptr ? idb : "trex";
  for ( char &c : base )
  {
    if ( c == '\\' )
      c = '/';
  }
  size_t slash = base.find_last_of('/');
  return slash == std::string::npos ? std::string(".") : base.substr(0, slash);
}

/// Base path for the exported files: "<dir>/<database name without extension>".
std::string export_base_path()
{
  const char *idb = get_path(PATH_TYPE_IDB);
  std::string name = idb != nullptr ? idb : "trex";
  for ( char &c : name )
  {
    if ( c == '\\' )
      c = '/';
  }
  size_t slash = name.find_last_of('/');
  name = slash == std::string::npos ? name : name.substr(slash + 1);
  size_t dot = name.find_last_of('.');
  if ( dot != std::string::npos && dot != 0 )
    name = name.substr(0, dot);

  return export_directory() + "/" + name;
}

void write_text_file(const std::string &path, const std::string &text)
{
  std::ofstream f(path, std::ios::binary);
  if ( !f )
  {
    warning("TRex: could not write %s", path.c_str());
    return;
  }
  f.write(text.data(), (std::streamsize)text.size());
  msg("[trexida] wrote %s\n", path.c_str());
}

} // namespace trexida::plugin
