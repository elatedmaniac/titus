@main def main(cpgFile: String) = {
  importCpg(cpgFile)
  println("FILES " + cpg.file.name.l.size + " " + cpg.file.name.l.take(5))
  println("METHODS_INTERNAL " + cpg.method.isExternal(false).size + " EXTERNAL " + cpg.method.isExternal(true).size + " CALLS " + cpg.call.size)
  cpg.method.isExternal(false).l.take(10).foreach(m => println("M " + m.fullName + " L" + m.lineNumber.getOrElse(-1)))
  val close = cpg.method.name("close").l
  println("CLOSE_METHODS " + close.map(m => m.fullName + " L" + m.lineNumber.getOrElse(-1) + " file=" + m.file.name.headOption.getOrElse("?")))
  close.foreach { m => println("CLOSE_CALLS " + m.call.l.map(c => c.lineNumber.getOrElse(-1) + ":" + c.name).take(40)) }
}
