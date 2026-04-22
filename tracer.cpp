#include <iostream>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <iomanip>

void run_debugger(pid_t child_pid) {
    int status;
    waitpid(child_pid, &status, 0); // Wait for child to stop

    std::cout << "--- PulseTrace: Attached to Process " << child_pid << " ---" << std::endl;

    // Add a target address (copy one from your previous run's output)
    long long target_address = 0x401000; 

	while (WIFSTOPPED(status)) {
	    struct user_regs_struct regs;
	    ptrace(PTRACE_GETREGS, child_pid, nullptr, &regs);

	    if (regs.rip == target_address) {
	        std::cout << "\n[BREAKPOINT REACHED] at 0x" << std::hex << regs.rip << std::endl;
	        std::cout << "Press Enter to continue..." << std::endl;
	        std::cin.get(); 
	    }

	    ptrace(PTRACE_SINGLESTEP, child_pid, nullptr, nullptr);
	    waitpid(child_pid, &status, 0);
	}
    std::cout << "\n--- Target Process Exited ---" << std::endl;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: ./tracer <path_to_program>" << std::endl;
        return 1;
    }

    pid_t pid = fork();
    if (pid == 0) {
        // Child Process
        ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        execl(argv[1], argv[1], nullptr);
    } else if (pid > 0) {
        // Parent Process (Debugger)
        run_debugger(pid);
    } else {
        perror("fork");
        return 1;
    }
    return 0;
}
