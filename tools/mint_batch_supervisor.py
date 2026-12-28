"""Single-tool POSIX supervisor. Only the batch runner owns the stdin writer."""
import json
import os
import resource
import select
import signal
import subprocess
import sys
import time


def resident_reader():
    if sys.platform == 'darwin':
        import ctypes

        # sys/proc_info.h: PROC_PIDTASKINFO, struct proc_taskinfo.
        proc_pidinfo = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True).proc_pidinfo
        proc_pidinfo.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                 ctypes.c_void_p, ctypes.c_int)
        info = ctypes.create_string_buffer(96)

        def resident(pid):
            if proc_pidinfo(pid, 4, 0, info, len(info)) != len(info):
                raise OSError('cannot read tool resident memory')
            return int.from_bytes(info.raw[8:16], sys.byteorder)
    elif sys.platform.startswith('linux'):
        page_size = os.sysconf('SC_PAGE_SIZE')

        def resident(pid):
            with open(f'/proc/{pid}/statm', 'rb') as stats:
                fields = stats.read(256).split()
            if len(fields) < 2:
                raise OSError('cannot read tool resident memory')
            return int(fields[1]) * page_size
    else:
        raise OSError('resident memory monitoring requires macOS or Linux')
    return resident


def parent_gone(interval):
    # The runner sends no payload. EOF also wakes us on SIGKILL or a crash.
    return bool(select.select([0], [], [], interval)[0])


def stop_group(child):
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        # macOS can briefly report EPERM for a just-exited group with no
        # signalable members. Only accept it after observing group removal.
        if sys.platform != 'darwin':
            raise
        for _ in range(10):
            time.sleep(0.01)
            child.poll()
            try:
                os.killpg(child.pid, 0)
            except ProcessLookupError:
                return
            except PermissionError:
                continue
        raise


def supervise(command, budget):
    resident = resident_reader() if budget else None
    if parent_gone(0):
        return {'exit_code': None, 'error': 'runner exited before launch'}
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, start_new_session=True)
    peak = 0
    try:
        while child.poll() is None:
            if resident:
                try:
                    peak = max(peak, resident(child.pid))
                except OSError as error:
                    # A process tearing down its address space can lose its
                    # memory counters just before wait reports an exit.
                    try:
                        child.wait(timeout=0.1)
                    except subprocess.TimeoutExpired:
                        raise error
                    break
                if peak > budget:
                    break
            if parent_gone(0.02):
                break
    finally:
        # Clean up same-group descendants even if the leader exited first.
        try:
            stop_group(child)
        except OSError as error:
            raise OSError(f'cannot stop tool group: {error}') from error
        finally:
            child.wait()
    result = {'exit_code': child.returncode}
    if resident:
        # This supervisor runs exactly one tool. Check short peaks too.
        unit = 1 if sys.platform == 'darwin' else 1024
        peak = max(peak, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * unit)
        if peak > budget:
            result.update(limit='memory', peak_memory_bytes=peak, error='resident memory limit exceeded')
    return result


if __name__ == '__main__':
    try:
        details = supervise(sys.argv[3:], int(sys.argv[2]))
    except (OSError, ValueError) as error:
        details = {'exit_code': None, 'error': str(error)[:256]}
    try:
        os.write(int(sys.argv[1]), json.dumps(details).encode('ascii'))
    except BrokenPipeError:
        pass  # The runner died. The process group has already been stopped.
