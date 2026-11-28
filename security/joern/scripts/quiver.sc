import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._
@main def main(cpgFile: String, outDir: String) = {
  importCpg(cpgFile)
  val m = cpg.method.name("quiver_data").isExternal(false).l.head
  println("METHOD " + m.fullName + " params=" + m.parameter.name.l + " line=" + m.lineNumber)
  def sink = cpg.call.name("stream").filter(_.code.startsWith("_quiver.stream"))
  println("SINK " + sink.l.map(c => c.method.fullName + " L" + c.lineNumber.getOrElse(-1) + " " + c.code.take(120)))
  println("SINK_ARGS " + sink.argument.l.map(a => a.argumentIndex + ":" + a.code.take(60)))
  def srcs = cpg.method.name("quiver_data").isExternal(false).parameter.filterNot(_.name == "this")
  val flows = sink.reachableByFlows(srcs).l
  println("FLOWS_TO_STREAM " + flows.size)
  flows.foreach(f => println("FLOW " + f.elements.map(_.asInstanceOf[io.shiftleft.codepropertygraph.generated.nodes.CfgNode]).map(e => e.method.name + "@" + e.lineNumber.getOrElse(-1) + ":" + e.code.take(50).replace("\n"," ")).mkString(" -> ")))
  def pathAssign = cpg.method.name("quiver_data").isExternal(false).ast.isCall.name("<operator>.assignment").filter(_.code.startsWith("path ="))
  println("PATH_ASSIGN " + pathAssign.l.map(c => "L" + c.lineNumber.getOrElse(-1) + " " + c.code.take(120)))
  val f2 = pathAssign.reachableByFlows(srcs).l
  println("FLOWS_TO_PATH " + f2.size)
  f2.foreach(f => println("FLOW " + f.elements.map(_.asInstanceOf[io.shiftleft.codepropertygraph.generated.nodes.CfgNode]).map(e => e.method.name + "@" + e.lineNumber.getOrElse(-1) + ":" + e.code.take(50).replace("\n"," ")).mkString(" -> ")))
  println("METHODS_NAMED_QUIVER " + cpg.method.filter(_.fullName.contains("quiver_data")).l.map(x => x.fullName + " L" + x.lineNumber.getOrElse(-1)))
  // closure: identifiers named path inside the nested get()
  println("PATH_IDS_IN_GET " + cpg.method.filter(_.fullName.contains("quiver_data")).filter(_.name == "get").ast.isIdentifier.name("path").l.map(i => "L" + i.lineNumber.getOrElse(-1) + " " + i.code))
  val f3 = sink.reachableByFlows(pathAssign.l.map(_.argument(1)).iterator).l
  println("FLOWS_PATH_TO_STREAM " + f3.size)
  java.nio.file.Files.write(java.nio.file.Paths.get(outDir + "/quiver_data.cfg.dot"), m.dotCfg.l.head.getBytes)
  java.nio.file.Files.write(java.nio.file.Paths.get(outDir + "/quiver_data.cpg14.dot"), m.dotCpg14.l.head.getBytes)
  println("WROTE dot")
}
