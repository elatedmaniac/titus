@main def main(cpgFile: String, outFile: String) = {
  importCpg(cpgFile)
  val sb = new StringBuilder
  def esc(s: String) = s.replace("\\","\\\\").replace("\"","\\\"")
  sb.append("{\"nodes\":[")
  val ms = cpg.method.isExternal(false).l
  sb.append(ms.map(m => s"""{"id":"${esc(m.fullName)}","name":"${esc(m.name)}","file":"${esc(m.file.name.headOption.getOrElse("?"))}","line":${m.lineNumber.getOrElse(-1)},"params":"${esc(m.parameter.name.l.filterNot(_=="this").mkString(","))}"}""").mkString(","))
  sb.append("],\"edges\":[")
  val edges = ms.flatMap(m => m.call.l.flatMap(c => c.callee.l.map(t => (m.fullName, t.fullName, t.isExternal, c.lineNumber.getOrElse(-1))))).distinct
  sb.append(edges.map{case (a,b,ext,l) => s"""{"from":"${esc(a)}","to":"${esc(b)}","external":$ext,"line":$l}"""}.mkString(","))
  sb.append("]}")
  java.nio.file.Files.write(java.nio.file.Paths.get(outFile), sb.toString.getBytes)
  println("NODES " + ms.size + " EDGES " + edges.size + " (external " + edges.count(_._3) + ")")
}
