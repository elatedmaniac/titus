import io.shiftleft.semanticcpg.language._
@main def main(cpgFile: String) = {
  importCpg(cpgFile)
  cpg.typeDecl.nameExact("GatedToolExecutor", "GatedToolExecutor<meta>", "_LoopGuard").l.foreach(t => println("TD name=" + t.name + " full=" + t.fullName + " code=" + t.code.take(40).replace("\n"," ") + " parent=" + t.astParentType + "/" + t.astParentFullName + " methods=" + t.method.name.l.take(4)))
  cpg.method.nameExact("_before_model").l.foreach(m => println("M " + m.fullName + " parent=" + m.astParentType + "/" + m.astParentFullName))
  cpg.method.fullName(".*quiver_data\\.get").l.foreach(m => println("M " + m.fullName + " parent=" + m.astParentType + "/" + m.astParentFullName))
  println("TD code prefixes: " + cpg.typeDecl.isExternal(false).code.l.map(_.take(6)).groupBy(identity).map{case(k,v)=>k+"="+v.size}.mkString(" "))
}
