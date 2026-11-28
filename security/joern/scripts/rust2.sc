import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._
@main def main(cpgFile: String) = {
  importCpg(cpgFile)
  def close = cpg.method.fullName(".*ticket::api::close")
  println("CLOSE_ORDER " + close.call.filter(c => Set("caller","with_store","principal","collection","resource","close").contains(c.name)).l.sortBy(_.lineNumber.getOrElse(0)).map(c => c.lineNumber.getOrElse(-1) + ":" + c.name + " mfn=" + c.methodFullName.take(80)))
  def reopen = cpg.method.fullName(".*ticket::api::reopen")
  println("REOPEN_ORDER " + reopen.call.filter(c => Set("caller","with_store").contains(c.name)).l.sortBy(_.lineNumber.getOrElse(0)).map(c => c.lineNumber.getOrElse(-1) + ":" + c.name))
  // handlers in api.rs that call with_store/store without principal before: list all methods calling with_store and whether they call principal/caller
  val ms = cpg.call.name("with_store").method.dedup.l
  println("WITH_STORE_METHODS " + ms.size)
  ms.foreach { m =>
    val auths = m.call.name("caller","principal").l.map(_.lineNumber.getOrElse(-1))
    val effects = m.call.name("with_store").l.map(_.lineNumber.getOrElse(-1))
    val ok = auths.nonEmpty && auths.min < effects.min
    println(s"  ${if (ok) "AUTH_FIRST" else "NO_AUTH_BEFORE"} ${m.fullName} auth@${auths} effect@${effects}")
  }
  // rust dataflow smoke test: `reference` path param of close -> with_store call
  val flows = close.call.name("with_store").reachableByFlows(close.parameter.name("reference")).l
  println("RUST_FLOWS_reference_to_with_store " + flows.size)
  flows.take(2).foreach(f => println("FLOW " + f.elements.map(_.asInstanceOf[io.shiftleft.codepropertygraph.generated.nodes.CfgNode]).map(e => e.method.name + "@" + e.lineNumber.getOrElse(-1) + ":" + e.code.take(40).replace("\n"," ")).mkString(" -> ")))
  println("UNRESOLVED_CALLS " + cpg.call.methodFullName(".*unresolved.*|<unknownFullName>").size + " of " + cpg.call.size)
}
