#include <iostream>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <capstone/capstone.h>

void disassemble(csh handle, uint8_t *code, size_t size, uint64_t address) {
    cs_insn *insn;
    size_t count = cs_disasm(handle, code, size, address, 1, &insn);
    if (count > 0) {
        std::cout << "  0x" << std::hex << insn[0].address << ":\t" 
                  << insn[0].mnemonic << "\t\t" << insn[0].op_str << std::endl;
        cs_free(insn, count);
    }
}

int main(int argc, char** argv) {
    if (argc < 2) return 1;

    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        execl(argv[1], argv[1], nullptr);
    } else {
        int status;
        waitpid(pid, &status, 0);

        csh handle;
        cs_open(CS_ARCH_X86, CS_MODE_64, &handle);

        std::cout << "--- Disassembling Execution Trace ---" << std::endl;

        while (WIFSTOPPED(status)) {
            struct user_regs_struct regs;
            ptrace(PTRACE_GETREGS, pid, nullptr, &regs);

            // Read 16 bytes of code from the child's memory at RIP
            uint64_t instr_bytes = ptrace(PTRACE_PEEKTEXT, pid, regs.rip, nullptr);
            
            disassemble(handle, (uint8_t*)&instr_bytes, 8, regs.rip);

            ptrace(PTRACE_SINGLESTEP, pid, nullptr, nullptr);
            waitpid(pid, &status, 0);
        }
        cs_close(&handle);
    }
    return 0;
}
