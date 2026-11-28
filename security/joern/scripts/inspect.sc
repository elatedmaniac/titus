import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._
import io.shiftleft.codepropertygraph.generated.nodes._
@main def main(cpgFile: String, sinks: String, srcNames: String) = {
  importCpg(cpgFile)
  val wanted = sinks.split(",").map { s => val Array(f, l) = s.split(":"); (f, l.toInt) }.toList
  val names = srcNames.split(",").toSet
  val srcs = cpg.method.isExternal(false).filter(m => names.contains(m.name)).parameter.filterNot(_.name == "this").l
  println("QUIVER_GET_CALLERS " + cpg.method.fullName(".*quiver_data\\.get").callIn.l.map(c => c.method.fullName + "@" + c.lineNumber.getOrElse(-1) + ":" + c.code.take(50)).mkString(" | "))
  wanted.foreach { case (f, l) =>
    val calls = cpg.call.filter(c => c.method.filename.endsWith(f) && c.lineNumber.contains(l)).l
    val args = calls.flatMap(_.argument.l).filter(a => a.argumentIndex == 1 && a.argumentName.isEmpty)
    println(s"== $f:$l calls=${calls.map(_.code.take(60)).distinct.mkString(" || ")}")
    println("   arg1=" + args.map(a => a.label + ":" + a.code.take(60)).distinct.mkString(" || "))
    val flows = args.iterator.reachableByFlows(srcs.iterator).l.take(4)
    flows.foreach { fl =>
      val els = fl.elements.collect { case n: CfgNode => n }
      println("   FLOW " + els.head.method.name + "." + els.head.code.take(20) + " ... " + els.takeRight(5).map(e => e.method.name + "@" + e.lineNumber.getOrElse(-1) + ":" + e.code.take(45).replace("\n"," ")).mkString(" -> "))
    }
  }
}
