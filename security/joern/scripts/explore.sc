@main def main(cpgFile: String) = {
  importCpg(cpgFile)
  println("FILES " + cpg.file.name.l.size)
  println("METHODS_INTERNAL " + cpg.method.isExternal(false).size + " EXTERNAL " + cpg.method.isExternal(true).size)
  println("CALLS " + cpg.call.size)
  println("ANNOTATIONS " + cpg.annotation.size)
  println("--- HTTP decorator calls (code starts with app.)")
  cpg.call.filter(c => c.code.startsWith("app.") && Set("get","post","put","delete","patch").contains(c.name)).l.take(12).foreach { c =>
    println(s"${c.file.name.headOption.getOrElse("?")}:${c.lineNumber.getOrElse(-1)} name=${c.name} mfn=${c.methodFullName} code=${c.code.take(140).replace("\n"," ")}")
  }
  println("--- main.py module-level calls sample")
  cpg.method.fullName(".*main.py:<module>").ast.isCall.l.filter(c => c.code.contains("app.post") || c.code.contains("app.delete")).take(6).foreach { c =>
    println(s"L${c.lineNumber.getOrElse(-1)} name=${c.name} mfn=${c.methodFullName} code=${c.code.take(160).replace("\n"," ")}")
  }
  println("--- methods in main.py (first 15)")
  cpg.method.filter(_.file.name.l.exists(_.endsWith("main.py"))).isExternal(false).l.take(15).foreach(m => println(s"L${m.lineNumber.getOrElse(-1)} ${m.name} params=${m.parameter.name.l.mkString(",")}"))
  println("--- decorated_method helper check: method.annotation / modifier")
  cpg.method.name("ingest_url").l.foreach { m =>
    println("annotations=" + m.annotation.code.l + " astParent=" + m.astParent.label + " enclosing=" + m.astParentFullName)
    println("preceding call in module: " + cpg.method.fullName(".*main.py:<module>").ast.isCall.filter(_.lineNumber.exists(l => l >= m.lineNumber.getOrElse(0) - 8 && l <= m.lineNumber.getOrElse(0))).code.l.map(_.take(120).replace("\n"," ")).mkString(" | "))
  }
}
