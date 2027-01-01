// Unit tests for the Ghidra-text lifted frontend (lifted_lifter.cpp).

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include <trex/error.hpp>
#include <trex/il.hpp>
#include <trex/inference_config.hpp>
#include <trex/lifted_frontend.hpp>

namespace {

struct ConfigGuard
{
  trex::InferenceConfig saved;
  ConfigGuard() : saved(trex::config()) {}
  ~ConfigGuard() { trex::config() = saved; }
};

std::string addr_str(uint64_t addr)
{
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%08llx", (unsigned long long)addr);
  return buf;
}

std::string pcode_line(uint64_t addr, const std::string &text)
{
  return "\t\t" + addr_str(addr) + " " + text + "\n";
}

std::string full_text(const std::string &functions, const std::string &address_lines =
                                                     "\t433 ram 8\n\t183 OTHER 4\n")
{
  return "PROGRAM\nname test\nbig_endian false\n\nADDRESS_SPACES\n" + address_lines +
         "\nPCODE_LISTING\n" + functions;
}

std::string single_function(uint64_t entry, const std::string &name,
                            const std::string &body, const std::string &unaffected = "")
{
  std::string out = "\t" + addr_str(entry) + " " + name + "\n";
  if ( !unaffected.empty() )
    out += "\t\t" + unaffected + "\n";
  out += body;
  return out;
}

} // namespace

TEST(LiftedLifter, ParsesEveryOpcodeAndControlFlowShape)
{
  ConfigGuard guard;
  const std::string u8a = "(unique, 0x10, 8)";
  const std::string u8b = "(unique, 0x20, 8)";
  const std::string u8o = "(unique, 0x0, 8)";
  const std::string u4a = "(unique, 0x30, 4)";
  const std::string u4b = "(unique, 0x40, 4)";
  const std::string u1a = "(unique, 0x50, 1)";
  const std::string u1b = "(unique, 0x60, 1)";
  const std::string u1o = "(unique, 0x70, 1)";
  const std::string c8a = "(const, 0x1, 8)";

  uint64_t addr = 0x100000;
  std::string body;
  auto add = [&](const std::string &line) {
    body += pcode_line(addr, line);
    ++addr;
  };

  // Loads and stores.
  add("---  STORE (const, 0x1b1, 8) , (ram, 0x10, 8) , " + u8a);
  add(u8o + " LOAD (const, 0x1b1, 8) , (ram, 0x10, 8)");
  add("---  CALLWITHFALLTHROUGH (ram, 0x1020, 8)");
  add("---  CALLWITHNOFALLTHROUGH (ram, 0x1030, 8)");

  // Unary/copy group, including every spelled opcode.
  add(u4a + " COPY " + u4b);
  add(u1o + " BOOL_NEGATE " + u1a);
  add("(unique, 0x80, 4) POPCOUNT " + u8a);
  add(u8a + " INT_2COMP " + u8b);
  add(u8a + " INT_NEGATE " + u8b);
  add(u8o + " INT_ZEXT " + u4a);
  add(u8o + " INT_SEXT " + u4a);
  add("---  RETURN " + u8a);

  // Indirect control flow, with both uppercase and lowercase hex targets.
  add("---  BRANCHIND (ram, 0x10, 8) INDIRECT_TARGETS: 0x1020 0X1030");
  add("---  CALLWITHFALLTHROUGHIND (ram, 0x10, 8) INDIRECT_TARGETS:");
  add("---  CALLWITHNOFALLTHROUGHIND (ram, 0x10, 8) INDIRECT_TARGETS: 0x2000");

  // Binary integer ops with matching operand/output sizes.
  for ( const char *op : { "INT_ADD", "INT_SUB", "INT_MULT", "INT_AND", "INT_OR",
                           "INT_XOR", "INT_DIV", "INT_REM", "INT_SDIV", "INT_SREM" } )
  {
    add(u8o + " " + op + " " + u8a + " , " + u8b);
    (void)c8a;
  }

  // Comparisons and carry/borrow ops output one byte.
  for ( const char *op : { "INT_EQUAL", "INT_NOTEQUAL", "INT_CARRY", "INT_SCARRY",
                           "INT_SBORROW", "INT_SLESS", "INT_LESS" } )
  {
    add(u1o + " " + op + " " + u8a + " , " + u8b);
  }

  // Shifts only require the left input to match the output size.
  for ( const char *op : { "INT_LEFT", "INT_RIGHT", "INT_SRIGHT" } )
  {
    add(u8o + " " + op + " " + u8a + " , " + c8a);
  }

  // Boolean binary ops and piece/subpiece.
  for ( const char *op : { "BOOL_OR", "BOOL_AND", "BOOL_XOR" } )
  {
    add(u1o + " " + op + " " + u1a + " , " + u1b);
  }
  add(u8o + " PIECE " + u4a + " , " + u4b);
  add(u4a + " SUBPIECE " + u8a + " , (const, 0x0, 8)");

  // Float/int conversions and unary float ops.
  add(u4a + " INT2FLOAT " + u8a);
  add(u8o + " TRUNC " + u4a);
  add(u8o + " ROUND " + u8a);
  add(u4a + " FLOAT2FLOAT " + u8a);
  add(u8o + " FLOAT_NEG " + u8a);
  add(u8o + " FLOAT_ABS " + u8a);
  add(u8o + " FLOAT_SQRT " + u8a);
  add(u1o + " FLOAT_NAN " + u8a);

  for ( const char *op : { "FLOAT_ADD", "FLOAT_SUB", "FLOAT_MULT", "FLOAT_DIV" } )
  {
    add(u8o + " " + op + " " + u8a + " , " + u8b);
  }
  for ( const char *op : { "FLOAT_EQUAL", "FLOAT_NOTEQUAL", "FLOAT_LESS",
                           "FLOAT_LESSEQUAL" } )
  {
    add(u1o + " " + op + " " + u8a + " , " + u8b);
  }

  // Branches with machine-address and constant (IL offset) targets.
  add("---  BRANCH (ram, 0x1020, 8)");
  add("---  BRANCH (const, 0x4, 8)");
  add("---  CBRANCH (ram, 0x1020, 8) , " + u1a);
  add("---  CBRANCH (const, 0x8, 8) , " + u1a);
  add("---  NOP  ---");

  const std::string text =
      full_text(single_function(0x100000, "ops", body, "Unaffected : (register, 0x18, 8) "));
  const auto program = trex::lift_program_from_lifted_text(text);
  ASSERT_EQ(program->functions.size(), (size_t)1);
  EXPECT_EQ(program->functions[0].name, std::string("ops"));
  EXPECT_EQ(program->functions[0].unaffected.size(), (size_t)1);
  EXPECT_NE(program->address_mapping.count(0x100000), (size_t)0);
  EXPECT_FALSE(program->instructions.empty());

  bool saw_processor = false;
  bool saw_branch_ind = false;
  bool saw_piece = false;
  bool saw_float_less = false;
  for ( const trex::Instruction &ins : program->instructions )
  {
    saw_processor = saw_processor || ins.op.kind == trex::OpKind::ProcessorException;
    saw_branch_ind = saw_branch_ind || ins.op.kind == trex::OpKind::BranchIndOffset;
    saw_piece = saw_piece || ins.op.kind == trex::OpKind::Piece;
    saw_float_less = saw_float_less || ins.op.kind == trex::OpKind::FloatLess;
  }
  EXPECT_FALSE(saw_processor);
  EXPECT_TRUE(saw_branch_ind);
  EXPECT_TRUE(saw_piece);
  EXPECT_TRUE(saw_float_less);

  // Empty-body function and uppercase address hex.
  const std::string empty_text =
      full_text("\t00200000 empty\n\n\t00200001 upper\n" +
                pcode_line(0x200001, "---  NOP  ---"));
  const auto program2 = trex::lift_program_from_lifted_text(empty_text);
  ASSERT_EQ(program2->functions.size(), (size_t)2);
  EXPECT_EQ(program2->functions[0].name, std::string("empty"));
  EXPECT_EQ(program2->functions[1].name, std::string("upper"));

  // Big-endian programs are accepted.
  std::string be = full_text(single_function(0x300000, "be",
                                             pcode_line(0x300000, "---  NOP  ---")));
  const std::string from = "big_endian false";
  be.replace(be.find(from), from.size(), "big_endian true");
  const auto be_program = trex::lift_program_from_lifted_text(be);
  EXPECT_EQ(be_program->address_spaces[0].endianness, trex::Endian::Big);
}

TEST(LiftedLifter, CallFallthroughFixupRewritesBranchAndAddsStackFixup)
{
  ConfigGuard guard;
  trex::config().stack_pointer_patch_after_call_fallthrough = true;
  trex::config().fix_ghidra_branch_to_next_insn_as_call_with_fallthrough = true;
  const uint64_t addr = 0x400000;
  std::string body;
  body += "\t\t;; CALL target\n";
  body += pcode_line(addr, "(unique, 0x10, 8) COPY (unique, 0x20, 8)");
  body += pcode_line(addr, "(unique, 0x10, 8) INT_ADD (unique, 0x10, 8) , (const, 0x4, 8)");
  body += pcode_line(addr, "(unique, 0x10, 8) INT_MULT (unique, 0x10, 8) , (const, 0x2, 8)");
  body += pcode_line(addr, "(register, 0x20, 8) INT_SUB (register, 0x20, 8) , (const, 0x8, 8)");
  body += pcode_line(addr, "---  STORE (const, 0x1b1, 8) , (register, 0x20, 8) , (unique, 0x10, 8)");
  body += pcode_line(addr, "---  BRANCH (ram, 0x100028, 8)");
  body += "\t;;commentwithoutspace\n";

  const std::string text = full_text(single_function(0x400000, "callfix", body));
  const auto program = trex::lift_program_from_lifted_text(text);
  ASSERT_EQ(program->functions.size(), (size_t)1);
  EXPECT_TRUE(program->aux_data_for_stack_pointer_fixups.has_value());
  ASSERT_TRUE(program->aux_data_for_stack_pointer_fixups.has_value());
  EXPECT_TRUE(program->aux_data_for_stack_pointer_fixups->second.count(0x100028));
  bool saw_call = false;
  for ( const trex::Instruction &ins : program->instructions )
    if ( ins.op.kind == trex::OpKind::CallWithFallthrough )
      saw_call = true;
  EXPECT_TRUE(saw_call);
}

TEST(LiftedLifter, CallFallthroughFixupSkipsNonMachineTargetAndHonorsConfig)
{
  ConfigGuard guard;
  trex::config().stack_pointer_patch_after_call_fallthrough = true;
  trex::config().fix_ghidra_branch_to_next_insn_as_call_with_fallthrough = false;
  const uint64_t addr = 0x410000;
  std::string body;
  body += "\t\t;; CALL target\n";
  body += pcode_line(addr, "(register, 0x20, 8) INT_SUB (register, 0x20, 8) , (const, 0x8, 8)");
  body += pcode_line(addr, "---  STORE (const, 0x1b1, 8) , (register, 0x20, 8) , (unique, 0x10, 8)");
  body += pcode_line(addr, "---  BRANCH (const, 0x4, 8)");
  const std::string text = full_text(single_function(0x410000, "nomachine", body));
  const auto program = trex::lift_program_from_lifted_text(text);
  EXPECT_FALSE(program->aux_data_for_stack_pointer_fixups.has_value());

  // Without stack-pointer patching the INT_SUB fixup is not emitted either.
  trex::config().stack_pointer_patch_after_call_fallthrough = false;
  const uint64_t addr2 = 0x420000;
  std::string body2;
  body2 += "\t\t;; CALL target\n";
  body2 += pcode_line(addr2, "(register, 0x20, 8) INT_SUB (register, 0x20, 8) , (const, 0x8, 8)");
  body2 += pcode_line(addr2, "---  NOP  ---");
  body2 += pcode_line(addr2, "---  NOP  ---");
  const std::string text2 = full_text(single_function(0x420000, "nopatch", body2));
  const auto program2 = trex::lift_program_from_lifted_text(text2);
  EXPECT_FALSE(program2->aux_data_for_stack_pointer_fixups.has_value());
}

TEST(LiftedLifter, RejectsMalformedLiftedTextAndInstructions)
{
  ConfigGuard guard;
  EXPECT_THROW(trex::lift_program_from_lifted_text(""), trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text("PROGRAM\n"), trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(
                   "PROGRAM\nname x\nbig_endian false\n\nADDRESS_SPACES\n433 ram 8\n"),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(
                   "PROGRAM\nname x\nbig_endian false\n\nPCODE_LISTING\n00100000 f\n"),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(
                   "PROGRAM\nname x\n\nADDRESS_SPACES\n433 ram 8\n\nPCODE_LISTING\n"),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(
                   "PROGRAM\nname x\nbig_endian maybe\n\nADDRESS_SPACES\n433 ram 8\n\nPCODE_LISTING\n"),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(
                   "PROGRAM\nname x\nbig_endian false\n\nADDRESS_SPACES\n433 other 8\n\nPCODE_LISTING\n"),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(
                   "PROGRAM\nname x\nbig_endian false\n\nADDRESS_SPACES\n433 ram nope\n\nPCODE_LISTING\n"),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(
                   full_text("\t00100000\n" + pcode_line(0x100000, "---  NOP  ---"))),
               trex::InvariantError);

  auto try_body = [&](const std::string &body, uint64_t entry = 0x100000) {
    return trex::lift_program_from_lifted_text(full_text(single_function(entry, "bad", body)));
  };
  EXPECT_THROW(try_body(pcode_line(0x100000, "---  NOP  ---") + "\t00100001\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body(pcode_line(0x100000, "---  BOGUS_OP  ---")), trex::InvariantError);
  EXPECT_THROW(try_body(pcode_line(0x100000, "---  NOP  bad")), trex::InvariantError);
  EXPECT_THROW(try_body(pcode_line(0x100000, "---  NOP  ---") + "no_space_line\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body(pcode_line(0x100000, "---  NOP  ---") +
                        "\t\t0x100001 (const, 0x1, 8) COPY (const, 0x2, 8) trailing\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body(pcode_line(0x100000, "---  NOP  ---") +
                        "\t\t0x100001 (const, 0x1, 8) COPY (const, 0x2, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\tzzz (unique, 0x0, 8) COPY (unique, 0x10, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (const, 0x0, 8) COPY (unique, 0x10, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (missing, 0x0, 8) COPY (unique, 0x10, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (ram, 0x, 8) NOP  ---\n"), trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (ram, 0xzz, 8) NOP  ---\n"), trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (ram, 0x1, zz) NOP  ---\n"), trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (ram, 0x1) NOP  ---\n"), trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (ram, 0x1, 8) NOP  bad\n"), trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (unique, 0x0, 8) NOP  ---\n"), trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 --- STORE (unique, 0x0, 8) , (ram, 0x10, 8) , (const, 1, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 --- STORE (const, 0x999, 8) , (ram, 0x10, 8) , (const, 1, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 --- STORE (const, 0x1b1, 8) , (const, 0x10, 8) , (const, 1, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 --- STORE (const, 0x1b1, 8) , (ram, 0x10, 4) , (const, 1, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (unique, 0x0, 8) LOAD (unique, 0x0, 8) , (ram, 0x10, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (unique, 0x0, 8) LOAD (const, 0x999, 8) , (ram, 0x10, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (unique, 0x0, 8) LOAD (const, 0x1b1, 8) , (const, 0x10, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (unique, 0x0, 8) LOAD (const, 0x1b1, 8) , (ram, 0x10, 4)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 --- LOAD (const, 0x1b1, 8) , (ram, 0x10, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 --- BRANCH (unique, 0x10, 8)\n"), trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 --- BRANCH ---\n"), trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 --- CALLWITHFALLTHROUGH (const, 0x1, 8)\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 --- BRANCHIND (ram, 0x10, 8) NO_TARGETS: 0x10\n"),
               trex::InvariantError);
  EXPECT_THROW(try_body("\t\t100000 (const, 0x0, 8) COPY (unique, 0x10, 8)\n"),
               trex::InvariantError);
}

TEST(LiftedLifter, RejectsMalformedUnaffectedAndCallOtherLines)
{
  ConfigGuard guard;
  auto try_body = [&](const std::string &body) {
    return trex::lift_program_from_lifted_text(full_text(single_function(0x100000, "bad", body)));
  };
  const std::string nop = pcode_line(0x100000, "---  NOP  ---");
  EXPECT_THROW(trex::lift_program_from_lifted_text(full_text(
                   "\t00100000 bad\n\t\tNotUnaffected: (register, 0x18, 8)\n" + nop)),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(full_text(
                   "\t00100000 bad\n\t\tUnaffected (register, 0x18, 8)\n" + nop)),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(full_text(
                   "\t00100000 bad\n\t\tUnaffected: (missing, 0x18, 8)\n" + nop)),
               trex::InvariantError);

  // CALLOTHER branches parse their operand shapes; the C++ parser currently rejects the
  // tab-stripped CALLOTHER_OPCODE marker at `munch`, which is itself a failure path.
  auto callother = [&](const std::string &opcode, const std::string &extra = "",
                       const std::string &output = "---") {
    const std::string line = output + "  CALLOTHER (unique, 0x10, 8) " + extra +
                             " CALLOTHER_OPCODE: " + opcode;
    return trex::lift_program_from_lifted_text(
        full_text(single_function(0x100000, "co", pcode_line(0x100000, line))));
  };
  EXPECT_THROW(callother("invalidInstructionException"), trex::InvariantError);
  EXPECT_THROW(callother("cpuid", "(unique, 0x20, 8)"), trex::InvariantError);
  EXPECT_THROW(callother("cpuid_brand_part1_info", "(unique, 0x20, 8)"), trex::InvariantError);
  EXPECT_THROW(callother("vpxor_avx", "(unique, 0x20, 8) , (unique, 0x30, 8)"),
               trex::InvariantError);
  EXPECT_THROW(callother("vpand_avx2", "(unique, 0x20, 8) , (unique, 0x30, 8)"),
               trex::InvariantError);
  EXPECT_THROW(callother("vpaddq_avx", "(unique, 0x20, 8) , (unique, 0x30, 8)"),
               trex::InvariantError);
  EXPECT_THROW(callother("vmovdqu_avx", "(unique, 0x20, 8)"), trex::InvariantError);
  EXPECT_THROW(callother("vmovd_avx", "(unique, 0x20, 4)", "(unique, 0x0, 8)"),
               trex::InvariantError);
  EXPECT_THROW(callother("vmovd_avx", "(unique, 0x20, 8)", "(unique, 0x0, 8)"),
               trex::InvariantError);
  EXPECT_THROW(callother("vmovq_avx", "(unique, 0x20, 16)", "(unique, 0x0, 8)"),
               trex::InvariantError);
  EXPECT_THROW(callother("vpunpcklwd_avx", "(unique, 0x20, 8) , (unique, 0x30, 8)"),
               trex::InvariantError);
  EXPECT_THROW(callother("vpmovzxbw_avx", "(unique, 0x20, 8)"), trex::InvariantError);
  EXPECT_THROW(callother("vpinsrb_avx",
                         "(unique, 0x20, 8) , (unique, 0x30, 8) , (const, 0x1, 1)"),
               trex::InvariantError);
  EXPECT_THROW(callother("vpinsrb_avx",
                         "(unique, 0x20, 8) , (unique, 0x30, 8) , (unique, 0x40, 1)"),
               trex::InvariantError);
  EXPECT_THROW(callother("LOCK"), trex::InvariantError);
  EXPECT_THROW(callother("UNLOCK"), trex::InvariantError);
  EXPECT_THROW(callother("not_a_real_callother"), trex::InvariantError);

  // Malformed call state machine sequences.
  const std::string call_prefix = "\t\t;; CALL target\n";
  EXPECT_THROW(trex::lift_program_from_lifted_text(full_text(single_function(
                   0x100000, "badcall",
                   call_prefix + pcode_line(0x100000, "---  NOP  ---")))),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(full_text(single_function(
                   0x100000, "badsub",
                   call_prefix +
                       pcode_line(0x100000, "(register, 0x20, 8) INT_SUB (register, 0x21, 8) , (const, 0x8, 8)")))),
               trex::InvariantError);
  EXPECT_THROW(trex::lift_program_from_lifted_text(full_text(single_function(
                   0x100000, "badstore",
                   call_prefix +
                       pcode_line(0x100000, "(register, 0x20, 8) INT_SUB (register, 0x20, 8) , (const, 0x8, 8)") +
                       pcode_line(0x100000, "---  NOP  ---")))),
               trex::InvariantError);
}
