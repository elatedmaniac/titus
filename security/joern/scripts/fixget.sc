import io.shiftleft.semanticcpg.language._
import io.shiftleft.codepropertygraph.generated.EdgeTypes
// Calls to a name that the enclosing method defines as a nested method must resolve only there.
@main def main(cpgFile: String) = {
  importCpg(cpgFile)
  var removed = 0; var added = 0; var sites = 0
  val diff = io.shiftleft.codepropertygraph.generated.Cpg.newDiffGraphBuilder
  cpg.method.isExternal(false).l.foreach { m =>
    val nested = cpg.method.filter(n => n.fullName.startsWith(m.fullName + ".") && !n.fullName.stripPrefix(m.fullName + ".").contains(".")).l
    nested.foreach { n =>
      m.ast.isCall.nameExact(n.name).filter(c => c.code.startsWith(n.name + "(") || c.code.startsWith("await " + n.name + "(")).l.foreach { c =>
        val wrong = c.outE(EdgeTypes.CALL).l.filter(_.dst != n)
        wrong.foreach { e => diff.removeEdge(e); removed += 1 }
        if (!c.outE(EdgeTypes.CALL).l.exists(_.dst == n)) { diff.addEdge(c, n, EdgeTypes.CALL); added += 1 }
        sites += 1
      }
    }
  }
  flatgraph.DiffGraphApplier.applyDiff(cpg.graph, diff)
  println(s"NESTED_SITES $sites REMOVED $removed ADDED $added")
  val q = cpg.method.name("quiver_data").isExternal(false).ast.isCall.nameExact("get").l
  println("QUIVER_GET_CALLEES " + q.map(c => c.code.take(30) + " -> " + c.callee.fullName.l.mkString("|")))
  save
}
