import python
import semmle.python.ApiGraphs

from string mod, string member, API::CallNode call
where
  mod = ["json", "hmac", "os", "socket", "pathlib", "subprocess", "importlib", "lldb", "gdb", "mitmproxy"] and
  call = API::moduleImport(mod).getMember(member).getACall()
select call.getLocation().getFile().getRelativePath(),
  call.getLocation().getStartLine(), mod, member
