import scala.util.matching.Regex
// Decorated defs are lowered to `name = deco(...)(def name(...))` module-level assignments.
@main def main(cpgFile: String, outFile: String) = {
  importCpg(cpgFile)
  val sb = new StringBuilder
  def esc(s: String) = s.replace("\\","\\\\").replace("\"","\\\"").replace("\n"," ")
  cpg.assignment.l.foreach { a =>
    val rhs = a.source.code
    val lhs = a.target.code
    if (rhs.contains(s"(def $lhs(")) {
      val deco = rhs.substring(0, rhs.indexOf(s"(def $lhs("))
      val m = cpg.method.name(lhs).isExternal(false).l.headOption
      val params = m.map(_.parameter.name.l.filterNot(_ == "this").mkString(",")).getOrElse("")
      val file = a.file.name.headOption.getOrElse("?")
      sb.append(s"""{"kind":"decorated","name":"${esc(lhs)}","file":"${esc(file)}","line":${a.lineNumber.getOrElse(-1)},"decorator":"${esc(deco.take(400))}","params":"${esc(params)}"}\n""")
    }
  }
  // Dict/list constants we care about, verbatim.
  cpg.assignment.filter(a => Set("DISPATCH","TOOL_TIER","_WRITE","_METERED").contains(a.target.code)).l.foreach { a =>
    sb.append(s"""{"kind":"const","name":"${a.target.code}","file":"${esc(a.file.name.headOption.getOrElse("?"))}","line":${a.lineNumber.getOrElse(-1)},"code":"${esc(a.source.code.take(6000))}"}\n""")
  }
  java.nio.file.Files.write(java.nio.file.Paths.get(outFile), sb.toString.getBytes)
  println("WROTE " + outFile)
}
