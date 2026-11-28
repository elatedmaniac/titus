import python
import semmle.python.ApiGraphs
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    source = API::moduleImport("json").getMember("loads").getACall() and
    source.getLocation().getFile().getRelativePath() = "bridge/hopper_bridge.py"
  }

  predicate isSink(DataFlow::Node sink) {
    exists(DataFlow::CallCfgNode call |
      call.getFunction().asExpr().(Name).getId() = "_dispatch" and
      call.getLocation().getFile().getRelativePath() = "bridge/hopper_bridge.py" and
      sink = call.getArg(1)
    )
    or
    exists(Function function, DataFlow::ParameterNode parameter |
      function.getQualifiedName() = "_dispatch" and
      function.getLocation().getFile().getRelativePath() = "bridge/hopper_bridge.py" and
      parameter.getParameter() = function.getArg(1) and sink = parameter
    )
  }
}

module Flow = TaintTracking::Global<Config>;

from DataFlow::Node source, DataFlow::Node sink
where Flow::flow(source, sink)
select source.getLocation().getStartLine(), sink.getLocation().getStartLine(),
  source.toString(), sink.toString()
