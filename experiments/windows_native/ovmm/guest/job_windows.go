// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"fmt"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ntResumeProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")

// startContained starts cmd in its own job object. OpenVMM runs a worker
// process beside the VMM; killing the VMM alone leaves the worker holding the
// VM's disks. Terminating the job stops both, and because the job is
// kill-on-close, a helper that dies takes its VMs with it. The process starts
// suspended so nothing it spawns can escape the job.
func startContained(cmd *exec.Cmd) (stop func(), err error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("job object: %w", err)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return nil, fmt.Errorf("job limits: %w", err)
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &windows.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	if err := cmd.Start(); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_SUSPEND_RESUME, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, proc)
		if err == nil {
			if r, _, e := ntResumeProcess.Call(uintptr(proc)); r != 0 {
				err = fmt.Errorf("resume: %v (status %#x)", e, r)
			}
		}
		windows.CloseHandle(proc)
	}
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		windows.CloseHandle(job)
		return nil, fmt.Errorf("contain openvmm: %w", err)
	}
	return func() {
		windows.TerminateJobObject(job, 1)
		cmd.Wait()
		windows.CloseHandle(job)
	}, nil
}
