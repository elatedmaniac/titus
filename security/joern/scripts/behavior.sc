import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._
import io.shiftleft.codepropertygraph.generated.nodes._
import io.shiftleft.codepropertygraph.generated.EdgeTypes

@main def main(cpgFile: String, outFile: String, namespace: String, configFile: String) = {
  importCpg(cpgFile)
  val config = ujson.read(java.nio.file.Files.readString(java.nio.file.Paths.get(configFile)))
  val codeLimit = config.obj.get("max_code_chars").map(_.num.toInt).getOrElse(1024)
  def nid(n: CfgNode): String = namespace + ":" + n.id.toString
  def owner(n: CfgNode): Option[Method] = n match {
    case m: Method => Some(m)
    case _ => Option(n.method)
  }
  def record(n: CfgNode): ujson.Obj = ujson.Obj(
    "id" -> nid(n), "kind" -> n.label, "code" -> n.code.take(codeLimit),
    "code_truncated" -> (n.code.length > codeLimit), "code_characters" -> n.code.length,
    "file" -> owner(n).map(_.filename).getOrElse("<unowned>"),
    "method" -> owner(n).map(_.fullName).getOrElse("<unowned>"),
    "method_id" -> owner(n).map(m => namespace + ":" + m.id.toString).getOrElse(namespace + ":unowned"),
    "owner_status" -> (if (owner(n).isDefined) "known" else "missing"),
    "line" -> n.lineNumber.getOrElse(-1))
  def scopedRecord(n: CfgNode): ujson.Obj = {
    val r = record(n)
    List("file", "method", "method_id").foreach(r.obj.remove)
    r
  }
  def reference(n: CfgNode): ujson.Obj = ujson.Obj("id" -> nid(n), "kind" -> n.label,
    "line" -> n.lineNumber.getOrElse(-1), "owner_status" -> (if (owner(n).isDefined) "known" else "missing"))
  def astRecord(n: CfgNode): ujson.Obj = {
    val r = scopedRecord(n)
    r("order") = ujson.Num(n.order)
    r("children") = ujson.Arr.from(n.astChildren.collect { case c: CfgNode => nid(c) }.l)
    n match {
      case i: Identifier =>
        r("name") = ujson.Str(i.name)
        r("type") = ujson.Str(i.typeFullName)
        r("references") = ujson.Arr.from(i.refsTo.l.map(t => namespace + ":" + t.id.toString))
      case c: Call =>
        r("name") = ujson.Str(c.name)
        r("arguments") = ujson.Arr.from(c.argument.l.map(a => ujson.Obj("id" -> nid(a), "position" -> a.argumentIndex, "name" -> a.argumentName.getOrElse(""))))
      case c: ControlStructure =>
        r("control_type") = ujson.Str(c.controlStructureType)
      case l: Literal => r("type") = ujson.Str(l.typeFullName)
      case f: FieldIdentifier => r("name") = ujson.Str(f.canonicalName)
      case _ => ()
    }
    r
  }
  val all = cpg.method.isExternal(false).l
  val byFile = all.groupBy(_.filename)
  val importEvidence = scala.collection.mutable.Map.empty[Long, ujson.Obj]
  val importOutcomes = scala.collection.mutable.Map.empty[String, Int].withDefaultValue(0)
  val resolveImports = config.obj.get("resolve_relative_imports").exists(_.bool)
  if (resolveImports) {
    val imports = cpg.imports.l.flatMap(i =>
      for (entity <- i.importedEntity.toList; alias <- i.importedAs.toList; file <- i.file.name.l)
        yield ((file, alias), i)).groupBy(_._1)
    val diff = io.shiftleft.codepropertygraph.generated.Cpg.newDiffGraphBuilder
    cpg.call.foreach { c =>
      val frontendEntity = c.methodFullName
      val source = owner(c).map(_.filename).getOrElse("")
      if (frontendEntity.startsWith("./") || frontendEntity.startsWith("../") || imports.contains((source, c.name))) {
        val matching = imports.getOrElse((source, c.name), Nil).filter { case (_, i) =>
          i.importedEntity.exists(e => (e.startsWith("./") || e.startsWith("../")) &&
            e.stripPrefix("./") == frontendEntity.stripPrefix("./"))
        }
        if (matching.size == 1 && matching.head._2.importedEntity.exists(_.lastIndexOf(':') > 0)) {
          val entity = matching.head._2.importedEntity.get
          val colon = entity.lastIndexOf(':')
          val module = entity.substring(0, colon)
          val exported = entity.substring(colon + 1)
          val directory = Option(java.nio.file.Paths.get(source).getParent).getOrElse(java.nio.file.Paths.get(""))
          val path = directory.resolve(module).normalize.toString
          val alternatives = if (path.endsWith(".js")) List(path, path.stripSuffix(".js") + ".ts", path.stripSuffix(".js") + ".tsx")
            else if (path.endsWith(".mjs")) List(path, path.stripSuffix(".mjs") + ".mts")
            else if (path.endsWith(".cjs")) List(path, path.stripSuffix(".cjs") + ".cts")
            else Nil
          val files = alternatives.filter(byFile.contains).filterNot(p => p.startsWith("../") || p.startsWith("/"))
          if (files.size == 1) {
            val file = files.head
            val programs = byFile(file).filter(_.fullName == file + "::program")
            val locals = programs.flatMap(_.ast.isCall.nameExact("<operator>.assignment").filter(a => owner(a).exists(_.fullName == file + "::program")).l.flatMap { a =>
              val lhs = a.argument.filter(_.argumentIndex == 1).l
              val rhs = a.argument.filter(_.argumentIndex == 2).l
              val exportedField = lhs.collect { case f: Call if f.name == "<operator>.fieldAccess" => f }.exists(f =>
                f.argument.filter(_.argumentIndex == 1).isIdentifier.nameExact("exports").nonEmpty &&
                f.argument.filter(_.argumentIndex == 2).collect { case f: FieldIdentifier => f.canonicalName }.contains(exported))
              if (exportedField) rhs.collect { case i: Identifier => i.name } else Nil
            })
            val targets = if (locals.size == 1) byFile(file).filter(_.fullName == file + "::program:" + locals.head) else Nil
            if (targets.size == 1 && c.callee.forall(_.isExternal)) {
              val target = targets.head
              diff.addEdge(c, target, EdgeTypes.CALL)
              importEvidence(c.id) = ujson.Obj("kind" -> "relative_import_export_candidate",
                "import_entity" -> entity, "import_file" -> source,
                "target_file" -> file, "target_id" -> (namespace + ":" + target.id.toString),
                "exported_name" -> exported, "local_name" -> locals.head,
                "assumption" -> "Static named import and unique direct export; runtime rebinding not evaluated")
              importOutcomes("added_candidate") += 1
            } else importOutcomes("export_or_target_not_unique_or_already_internal") += 1
          } else importOutcomes("target_file_missing_or_ambiguous") += 1
        } else importOutcomes("import_binding_missing_or_ambiguous") += 1
      }
    }
    flatgraph.DiffGraphApplier.applyDiff(cpg.graph, diff)
  }
  val names = config("methods").arr.map(_.str).toSet
  val selected = all.filter(m => names.isEmpty || names.contains(m.name) || names.contains(m.fullName))
  def methodRecord(m: Method): ujson.Obj = ujson.Obj(
    "id" -> (namespace + ":" + m.id.toString),
    "symbol" -> m.fullName, "name" -> m.name, "file" -> m.filename,
    "line" -> m.lineNumber.getOrElse(-1),
    "entry_nodes" -> ujson.Arr.from(m.cfgFirst.l.map(nid)),
    "ast" -> ujson.Arr.from(m.ast.collect { case n: CfgNode => n }.filter(n => owner(n).exists(_.id == m.id)).map(astRecord)),
    "parameters" -> ujson.Arr.from(m.parameter.l.map(p => {
      val r = record(p)
      r("name") = ujson.Str(p.name)
      r("index") = ujson.Num(p.index)
      r
    })),
    "calls" -> ujson.Arr.from(m.ast.isCall.filter(c => owner(c).exists(_.id == m.id)).map(c => {
      val r = record(c)
      r("name") = ujson.Str(c.name)
      r("operator") = ujson.Bool(c.name.startsWith("<operator>"))
      r("arguments") = ujson.Arr.from(c.argument.l.map(a => ujson.Obj(
        "id" -> nid(a), "position" -> a.argumentIndex,
        "name" -> a.argumentName.getOrElse(""), "code" -> a.code.take(codeLimit),
        "code_truncated" -> (a.code.length > codeLimit), "code_characters" -> a.code.length)))
      val targets = c.callee.l
      r("callee_candidates") = ujson.Arr.from(targets.map(t => ujson.Obj(
        "id" -> (namespace + ":" + t.id.toString), "symbol" -> t.fullName, "external" -> t.isExternal)))
      r("resolution") = ujson.Str(if (targets.isEmpty) "unresolved" else "candidate_set")
      importEvidence.get(c.id).foreach(e => r("relative_import_evidence") = e)
      r("control_dependencies") = ujson.Arr.from(c.controlledBy.map(reference))
      r
    })),
    "cfg" -> ujson.Arr.from(m.ast.collect { case n: CfgNode => n }.filter(n => owner(n).exists(_.id == m.id)).map(n => {
      val r = scopedRecord(n)
      r("successors") = ujson.Arr.from(n.cfgNext.map(reference))
      r
    }))
  )
  def flowRecord(q: ujson.Value): ujson.Obj = {
    val sources = cpg.method.fullNameExact(q("source_method").str).parameter.nameExact(q("source_parameter").str).l
    val calls = cpg.method.fullNameExact(q("sink_method").str).ast.isCall
      .filter(c => c.name == q("sink_call").str &&
        (!q.obj.contains("sink_code") || c.code == q("sink_code").str)).l
    val sinks = calls.flatMap(_.argument.l.filter(a =>
      if (q.obj.contains("sink_argument_name")) a.argumentName.contains(q("sink_argument_name").str)
      else a.argumentIndex == q("sink_argument_index").num.toInt && a.argumentName.isEmpty))
    val limit = config("path_limit").num.toInt
    val paths = sinks.iterator.reachableByFlows(sources.iterator).take(limit + 1).l
    ujson.Obj("selector" -> q, "source_count" -> sources.size, "sink_count" -> sinks.size,
      "status" -> (if (sources.isEmpty || sinks.isEmpty) "selector_unmatched" else "queried"),
      "truncated" -> (paths.size > limit), "path_limit" -> limit,
      "paths" -> ujson.Arr.from(paths.take(limit).map(p =>
        ujson.Arr.from(p.elements.collect { case n: CfgNode => record(n) }))))
  }
  var orphanCount = 0L
  val orphanKinds = scala.collection.mutable.Map.empty[String, Int].withDefaultValue(0)
  val orphanSamples = scala.collection.mutable.ArrayBuffer.empty[ujson.Value]
  cpg.all.collect { case n: CfgNode => n }.foreach { n =>
    if (owner(n).isEmpty) {
      orphanCount += 1
      orphanKinds(n.label) += 1
      if (orphanSamples.size < 32) orphanSamples += record(n)
    }
  }
  val data = ujson.Obj("schema" -> "joern-behavior-v2", "namespace" -> namespace,
    "node_layout" -> "AST and CFG nodes inherit method/file from their container; successor and control-dependency targets are ID references",
    "code_text" -> ujson.Obj("max_characters" -> codeLimit, "complete_text" -> "Captured source and CPG; truncation is explicit per record"),
    "relative_import_resolution" -> ujson.Obj("enabled" -> resolveImports,
      "outcomes" -> ujson.Obj.from(importOutcomes.map { case (k, v) => k -> ujson.Num(v) }),
      "scope" -> "Unique relative named imports and direct exports only; original frontend candidates retained; query-local CALL edges"),
    "coverage" -> ujson.Obj("cpg_internal_methods" -> all.size, "exported_methods" -> selected.size,
      "method_export_percent" -> (if (all.isEmpty) ujson.Null else ujson.Num(100.0 * selected.size / all.size)),
      "method_denominator" -> "Joern internal methods in explicitly captured source, including synthetic methods",
      "unowned_cfg_nodes" -> ujson.Num(orphanCount.toDouble),
      "unowned_cfg_nodes_by_kind" -> ujson.Obj.from(orphanKinds.map { case (k, v) => k -> ujson.Num(v) }),
      "unowned_cfg_node_samples" -> ujson.Arr.from(orphanSamples),
      "internal_method_files" -> ujson.Arr.from(all.map(_.filename).distinct.sorted),
      "unmatched_method_selectors" -> ujson.Arr.from(names.filterNot(n => all.exists(m => m.name == n || m.fullName == n)))),
    "limitations" -> ujson.Arr(
      "No auth, validation, throttling or security verdicts",
      "CFG branch polarity and complete exceptional behavior are not established",
      "Callee sets are candidates, including external stubs; empty sets are unresolved",
      "External propagation uses Joern defaults; paths are not feasibility proofs",
      "Method selection limits export, not parsing; excluded source is outside the analysis",
      "This extraction layer does not evaluate middleware, policies or security requirements; value reasoning is a separate opt-in query"))
  // Keep only one method's JSON live; the CPG and largest method still need heap.
  val writer = java.nio.file.Files.newBufferedWriter(java.nio.file.Paths.get(outFile))
  try {
    writer.write(ujson.write(data).dropRight(1))
    writer.write(",\"methods\":[")
    selected.iterator.zipWithIndex.foreach { case (m, i) =>
      if (i > 0) writer.write(",")
      writer.write(ujson.write(methodRecord(m)))
    }
    writer.write("],\"flows\":[")
    config("flows").arr.iterator.zipWithIndex.foreach { case (q, i) =>
      if (i > 0) writer.write(",")
      writer.write(ujson.write(flowRecord(q)))
    }
    writer.write("]}")
  } finally writer.close()
  println("EXPORTED methods=" + selected.size + " flow_queries=" + config("flows").arr.size)
}
