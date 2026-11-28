import io.shiftleft.semanticcpg.language._
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.codepropertygraph.generated.nodes._

// Pass-2 graph fixups, applied once to the CPG built from bot_src/ (the copy that
// carries app/_bridge.py). Two things:
//  1. Count the CALL edges the bridge made explicit (dynamic dispatch, model->tool,
//     MCP->agent.run); they already exist because the bridge is ordinary Python.
//  2. Prune name-only call resolution: `recv.name(...)` where `recv` is NOT an imported
//     module must not resolve to a free function called `name` in some other file.
//     This is what linked `row.get("Ticker")` inside quiver_data to feeds.py:get.
@main def main(cpgFile: String) = {
  importCpg(cpgFile)
  val modules = cpg.file.name.l.map(_.split("/").last.stripSuffix(".py")).toSet
  // A free function: internal method whose AST parent is the module (or a function), not a class.
  def isFreeFunction(m: Method) = !m.isExternal && !m.astParentType.equals("TYPE_DECL") && !m.fullName.endsWith("<module>")
  // pysrc2cpg gives every function its own TypeDecl; real classes are the ones whose code starts with "class ".
  // pysrc2cpg gives every function its own TypeDecl; a real class is the one that also has an `X<meta>` twin.
  val classFull = cpg.typeDecl.filter(_.name.endsWith("<meta>")).fullName.map(_.stripSuffix("<meta>")).toSet
  val classMethodFull = cpg.method.filter(m => m.fullName.lastIndexOf('.') > 0 && classFull.contains(m.fullName.substring(0, m.fullName.lastIndexOf('.')))).fullName.toSet
  println(s"CLASSES ${classFull.size} CLASS_METHODS ${classMethodFull.size} (quiver_data.get is class method: ${classMethodFull.exists(_.endsWith("quiver_data.get"))})")
  val diff = io.shiftleft.codepropertygraph.generated.Cpg.newDiffGraphBuilder
  var pruned = 0; var sites = 0
  val recvRe = """^(await\s+)?([A-Za-z_][\w\.]*?)\.([A-Za-z_]\w*)\(""".r
  cpg.call.l.foreach { c =>
    recvRe.findFirstMatchIn(c.code).foreach { m =>
      val recv = m.group(2); val name = m.group(3)
      val recvRoot = recv.split("\\.").head
      if (!modules.contains(recvRoot) && name == c.name) {
        val bad = c.outE(EdgeTypes.CALL).l.filter { e =>
          val callee = e.dst.asInstanceOf[Method]
          !callee.isExternal && !classMethodFull.contains(callee.fullName) && callee.name == name
        }
        if (bad.nonEmpty) { sites += 1; bad.foreach { e => diff.removeEdge(e); pruned += 1 } }
      }
    }
  }
  flatgraph.DiffGraphApplier.applyDiff(cpg.graph, diff)
  println(s"PRUNED_RECEIVER_CALLS sites=$sites edges=$pruned")
  // Bridge edge inventory.
  if (cpg.method.nameExact("dispatch").filter(_.filename.endsWith("_bridge.py")).isEmpty) { println("NO_BRIDGE (prune only)"); save; sys.exit(0) }
  val dispatch = cpg.method.nameExact("dispatch").filter(_.filename.endsWith("_bridge.py")).l.head
  val model = cpg.method.nameExact("model").filter(_.filename.endsWith("_bridge.py")).l.head
  val toHandlers = dispatch.ast.isCall.callee.isExternal(false).filter(m => m.filename.endsWith("tools.py") || m.filename.endsWith("resource_tools.py")).dedup.l
  println(s"BRIDGE dispatch->handlers methods=${toHandlers.size} callsites=${dispatch.ast.isCall.filter(c => c.callee.isExternal(false).exists(m => m.filename.endsWith("tools.py") || m.filename.endsWith("resource_tools.py"))).size}")
  println(s"BRIDGE model->dispatch callsites=${model.ast.isCall.nameExact("dispatch").size}")
  println(s"BRIDGE _run_tool->dispatch callsites=${cpg.method.nameExact("_run_tool").ast.isCall.nameExact("dispatch").size}")
  println(s"BRIDGE _turn->model callsites=${cpg.method.nameExact("_turn").ast.isCall.nameExact("model").size}")
  println("BRIDGE ask_discord_agent->run callees: " + cpg.method.nameExact("ask_discord_agent").ast.isCall.filter(_.code.startsWith("_agent_run(")).callee.fullName.l.distinct.mkString("|"))
  println("QUIVER row.get callees: " + cpg.method.nameExact("quiver_data").ast.isCall.nameExact("get").filter(_.code.startsWith("row.get")).callee.fullName.l.distinct.mkString("|"))
  save
}
