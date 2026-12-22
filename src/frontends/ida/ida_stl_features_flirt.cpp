#include <ida.hpp>
#include <funcs.hpp>
#include <hexrays.hpp>
#include <bytes.hpp>
#include <name.hpp>
#include <nalt.hpp>
#include <segment.hpp>
#include <ua.hpp>
#include <xref.hpp>
#include <ida_sdk_macros.hpp>

#include "ida_stl_features_internal.hpp"

#include <map>
#include <string>
#include <vector>

namespace trex::ida::detail {

/// Apply a FLIRT signature to every function entry to observe its match, then restore the IDB
/// name. Returns EA -> FLIRT name for matches that renamed an auto/dummy function; the fusion
/// engine decides whether that name is accepted and written back.
std::map<ea_t, std::string> apply_flirt(const std::vector<func_t *> &functions,
                                        const StlFeatureOptions &options, int &matches,
                                        std::string &log_text)
{
  std::map<ea_t, std::string> flirt_names;
  matches = 0;
#if defined(IDA_SDK_VERSION) && IDA_SDK_VERSION >= 940
  if ( options.flirt_sig_path.empty() )
    return flirt_names;
  std::string path = options.flirt_sig_path;
  for ( char &c : path )
  {
    if ( c == '\\' )
      c = '/';
  }
  const size_t slash = path.find_last_of('/');
  const std::string file = slash == std::string::npos ? path : path.substr(slash + 1);
  std::string stem = file;
  const size_t dot = stem.find_last_of('.');
  if ( dot != std::string::npos )
    stem = stem.substr(0, dot);

  int planned = plan_to_apply_idasgn(path.c_str());
  if ( planned == 0 )
    planned = plan_to_apply_idasgn(file.c_str());
  if ( planned == 0 )
    planned = plan_to_apply_idasgn(stem.c_str());
  if ( planned == 0 )
  {
    log_text += "trexida: flirt unavailable (could not load " + path + ")\n";
    return flirt_names;
  }

  // plan_to_apply_idasgn keeps whatever spelling it was given as the signature's short name.
  // Read the name actually stored in the signature list; passing a guessed stem silently applies
  // nothing even though the signature is loaded.
  std::string signame;
  int signame_index = -1;
  for ( int i = 0; i < get_idasgn_qty(); ++i )
  {
    qstring name;
    qstring optlibs;
    if ( get_idasgn_desc(&name, &optlibs, i) < 0 )
      continue;
    const std::string n = name.c_str();
    if ( n == path || n == file || n == stem )
    {
      signame = n;
      signame_index = i;
      break;
    }
  }
  if ( signame.empty() )
  {
    log_text += "trexida: flirt unavailable (signature name not found)\n";
    return flirt_names;
  }

  int total_matches = 0;
  for ( func_t *pfn : functions )
  {
    const ea_t ea = pfn->start_ea;
    const bool was_auto = has_auto_name(get_full_flags(ea)) || has_dummy_name(get_full_flags(ea));
    const std::string old_name = func_name_at(ea);
    const int res = apply_idasgn_to(signame.c_str(), ea, false);
    if ( res != LIBFUNC_FOUND )
      continue;
    ++total_matches;
    const std::string new_name = func_name_at(ea);
    if ( new_name != old_name )
    {
      if ( was_auto && !new_name.empty() )
        flirt_names[ea] = new_name;
      // Keep the database unchanged until the fusion engine has accepted a name.
      if ( !set_name(ea, old_name.c_str(), SN_FORCE | SN_NOWARN) )
        set_name(ea, "", SN_NOWARN);
    }
  }
  matches = total_matches;
  // The signature was only needed for the virtual match pass; leaving it planned would let IDA
  // auto-apply its names the next time the database is opened.
  if ( signame_index >= 0 && calc_idasgn_state(signame_index) == IDASGN_PLANNED )
    del_idasgn(signame_index);
  if ( total_matches == 0 )
    log_text += "trexida: flirt unavailable (no function matched)\n";
#else
  (void)functions;
  (void)options;
  if ( !options.flirt_sig_path.empty() )
    log_text += "trexida: flirt unavailable (SDK too old)\n";
#endif
  return flirt_names;
}

} // namespace trex::ida::detail
