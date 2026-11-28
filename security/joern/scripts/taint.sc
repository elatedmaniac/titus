import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._
@main def main(cpgFile: String, entries: String, outFile: String) = {
  importCpg(cpgFile)
  val entryNames = entries.split(",").map(_.trim).filter(_.nonEmpty).toSet
  val sinkNames = Set("system","popen","run","call","check_output","Popen","eval","exec","execute","executescript","executemany","open","write_text","write_bytes","stream","request","get","post","put","delete","patch","graph_query","graph_write","unlink","rmtree","remove")
  val receiverRe = "^(_quiver|_api|_ds|_docling|_tavily|_nvd_http|_kev_http|_epss_http|_attack_http|httpx|subprocess|os|c|client|conn|cur|cursor|db|sqlite3|r|session|self\\.client|store\\.client)\\.".r
  def sinks = cpg.call.filter { c =>
    sinkNames.contains(c.name) && (receiverRe.findFirstIn(c.code).isDefined || Set("eval","exec","open","graph_query","graph_write","write_text","write_bytes","execute","executescript").contains(c.name) || c.code.startsWith("subprocess.") || c.code.startsWith("os."))
  }
  def sources = cpg.method.isExternal(false).nameExact(entryNames.toSeq: _*).parameter.filterNot(_.name == "this")
  val sb = new StringBuilder
  def esc(s: String) = s.replace("\\","\\\\").replace("\"","\\\"").replace("\n"," ")
  val flows = sinks.reachableByFlows(sources).l
  println("FLOWS " + flows.size)
  flows.foreach { f =>
    val els = f.elements.map(_.asInstanceOf[io.shiftleft.codepropertygraph.generated.nodes.CfgNode])
    val src = els.head; val snk = els.last
    val methods = els.map(_.method.name).distinct
    val srcM = src.method.name
    val snkM = snk.method.name
    val srcCode = src match { case p: io.shiftleft.codepropertygraph.generated.nodes.MethodParameterIn => p.name; case n => n.code }
    sb.append(s"""{"source_method":"${esc(srcM)}","source":"${esc(srcCode)}","sink_method":"${esc(snkM)}","sink_file":"${esc(snk.file.name.headOption.getOrElse("?"))}","sink_line":${snk.lineNumber.getOrElse(-1)},"sink":"${esc(snk.code.take(200))}","interprocedural":${methods.size > 1},"path_methods":"${esc(methods.mkString(" > "))}","steps":${els.size}}\n""")
  }
  java.nio.file.Files.write(java.nio.file.Paths.get(outFile), sb.toString.getBytes)
  println("SINKS_TOTAL " + sinks.size + " SOURCES " + sources.size)
  println("WROTE " + outFile)
}
