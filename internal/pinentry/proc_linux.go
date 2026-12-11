package pinentry

import "syscall"

// Pdeathsig fires when the parent thread exits, so the child dies with the agent.
func platformAttr(a *syscall.SysProcAttr) { a.Pdeathsig = syscall.SIGKILL }
