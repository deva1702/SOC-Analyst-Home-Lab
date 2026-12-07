# SOC Investigation Summary

**Generated:** 2026-12-07T13:54:46.105672+05:30
**Total investigations:** 1

## Investigation Results

### Investigation 1

- **Timestamp:** 2026-12-06T19:26:39.1339236+05:30
- **Parent process:** C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
- **Parent PID:** 23412
- **Child process:** C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
- **Child PID:** 12832
- **Command line:** `"c:\windows\system32\windowspowershell\v1.0\powershell.exe" -noprofile -executionpolicy bypass -command "write-output soc_multi_event_test" `
- **Matched indicators:** -executionpolicy bypass
- **Severity:** Medium
- **Classification:** Benign Lab Activity
- **Confidence:** High
- **Analyst note:** Matches a controlled test command generated during SOC lab validation.

## Overall Conclusion

1 investigation(s) matched a known controlled lab marker; 0 remain unclassified or require review. Lab markers are context for this environment and do not establish that similar activity elsewhere is benign.

No malware or security compromise was established by these tests.