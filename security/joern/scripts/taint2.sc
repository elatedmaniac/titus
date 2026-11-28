import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._
import io.shiftleft.codepropertygraph.generated.nodes._

// Pass 2 taint: narrowed sinks (c), sanitizer models (b), two source classes.
//   origin=user : parameters of Discord/MCP entry handlers (message text, slash args, MCP prompt)
//   origin=tool : parameters of DISPATCH handlers (what the model fills in)
// With the bridge, user-origin flows run entry -> agent.run -> _turn -> _bridge.model -> dispatch -> handler -> sink.
@main def main(cpgFile: String, userEntries: String, toolEntries: String, outFile: String, summaryFile: String) = {
  importCpg(cpgFile)
  val userNames = userEntries.split(",").map(_.trim).filter(_.nonEmpty).toSet
  val toolNames = toolEntries.split(",").map(_.trim).filter(_.nonEmpty).toSet
  def isHandlerFile(m: Method) = m.filename.endsWith("tools.py") || m.filename.endsWith("resource_tools.py")
  val userSrc = cpg.method.isExternal(false).filter(m => userNames.contains(m.name) && !isHandlerFile(m)).parameter.filterNot(p => Set("this", "self", "interaction", "ctx").contains(p.name)).l
  val toolSrc = cpg.method.isExternal(false).filter(m => toolNames.contains(m.name) && isHandlerFile(m)).parameter.filterNot(_.name == "this").l
  val toolSrcIds = toolSrc.map(_.id).toSet

  // ---- sinks, by class ----
  val httpRecv = """^(await\s+)?(_quiver|_api|_ds|_docling|_tavily|_nvd_http|_kev_http|_epss_http|_attack_http|httpx|client|c|session|self\._client|_graph|_link|_provisioner|graph\._client)\.""".r
  val sqlRecv = """^(await\s+)?(conn|cur|cursor|db|self\._conn|self\.conn|session|tx|c)\.""".r
  def sinkClass(c: Call): Option[String] = {
    val n = c.name; val code = c.code
    if (Set("system", "popen").contains(n) && code.startsWith("os.")) Some("exec")
    else if (code.startsWith("subprocess.") || code.contains("create_subprocess")) Some("exec")
    else if (n == "eval" || n == "exec") Some("exec")
    else if (Set("execute", "executemany", "executescript").contains(n) && sqlRecv.findFirstIn(code).isDefined) Some("sql")
    else if (Set("graph_query", "graph_write", "database_query", "database_mutate").contains(n)) Some("cypher")
    else if (n == "query" && (code.startsWith("graph.") || code.contains("cypher"))) Some("cypher")
    else if (n == "open" && (code.startsWith("open(") || code.startsWith("os.open("))) Some("file")
    else if (Set("write_text", "write_bytes", "unlink", "mkdir", "rmtree", "touch").contains(n) && !code.startsWith("os.environ")) Some("file")
    else if (Set("rename", "replace", "remove").contains(n) && (code.startsWith("os.") || code.startsWith("shutil.") || """^(tmp|path|p|target|dest|src|file|directory|manifest)\.""".r.findFirstIn(code).isDefined)) Some("file")
    else if (n == "open" && !code.startsWith("open(")) Some("file") // Path(...).open(...)
    else if (Set("stream", "request", "get", "post", "put", "delete", "patch").contains(n) && httpRecv.findFirstIn(code).isDefined) Some("http")
    else None
  }
  val sinkCalls = cpg.call.l.flatMap(c => sinkClass(c).map(k => (c, k)))
  println("SINK_CALLS " + sinkCalls.groupBy(_._2).map { case (k, v) => k + "=" + v.size }.mkString(" "))

  // The tainted thing must be the dangerous argument, not a json= body or a parameter tuple.
  def dangerousArg(c: Call, k: String, a: Expression): Boolean = {
    val idx = a.argumentIndex; val nm = a.argumentName.getOrElse("")
    k match {
      case "exec"   => idx >= 1 || nm.nonEmpty
      case "sql"    => idx == 1
      case "cypher" => idx == 1 || Set("cypher", "query", "statement").contains(nm)
      case "file"   => if (c.code.startsWith("open(") || c.code.startsWith("os.open(")) idx == 1 else idx == 0
      case "http"   => (c.name match { case "stream" | "request" => idx == 2; case _ => idx == 1 }) && nm.isEmpty
      case _ => false
    }
  }
  val sinkArgs = sinkCalls.flatMap { case (c, k) => c.argument.l.filter(a => dangerousArg(c, k, a)).map(a => (a, c, k)) }
  // ds-kernel code: the "code" value of the json= dict sent to _ds.post("/exec", ...)
  val dsCode = cpg.call.nameExact("post").filter(_.code.startsWith("_ds.post(\"/exec\"")).l
  val dsArgs = dsCode.flatMap(c => c.argument.l.filter(a => a.argumentName.contains("json")).map(a => (a, c, "dscode")))
  val allSinkArgs = sinkArgs ++ dsArgs
  println("SINK_ARGS " + allSinkArgs.groupBy(_._3).map { case (k, v) => k + "=" + v.size }.mkString(" "))
  val argById = allSinkArgs.map { case (a, c, k) => a.id -> (c, k) }.toMap

  // ---- sanitizers ----
  val pathSan = List("uuid.UUID(", "identifier(", "parse_ref(", "secrets.token_hex(", "_QUIVER_DATASETS.get(", "_TICKER.match(", "_api_target(", "_norm_url(", "_in_corpus(", "corpus_scope(", "ingest_scope(", "tier_allows(", "access_denial(", "tool_enabled(", "tool_catalog.", "_scan_origin(", "_source_of(", "_normalise_arxiv_id(", "_split_ref(", "_dataset_url_reason(", "_bad_scope(", "_safe_", "quote(", "re.fullmatch(", "_ID.match(", "_REF.match(")
  val guardRe = """^(?:(_[A-Z_]+\.(?:match|fullmatch))|(_TICKER\.match|_api_target|_QUIVER_DATASETS\.get|_dataset_url_reason|_bad_scope|_source_of|_split_ref|_normalise_arxiv_id|_norm_url|_in_corpus|uuid\.UUID|identifier|parse_ref))\(\s*([A-Za-z_]\w*)""".r
  val formatOps = Set("<operator>.formatString", "<operator>.formattedValue", "<operator>.addition", "format", "<operator>.modulo", "join", "<operator>.division")

  def esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ")
  val sb = new StringBuilder
  var counts = scala.collection.mutable.Map[String, Int]().withDefaultValue(0)
  def analyse(flows: List[io.joern.dataflowengineoss.language.Path], origin: String) = {
    flows.foreach { f =>
      val els = f.elements.collect { case n: CfgNode => n }
      val src = els.head; val last = els.last
      // Joern lets any argument of an external call taint its siblings and receiver; a flow that
      // arrives at the dangerous argument only from a sibling of the same call is that artefact.
      val sibling = els.size >= 2 && (els(els.size - 2) match {
        case e: Expression => e.astParent == last.astParent || (last.astParent match { case c: Call => c.argument.l.exists(_.id == e.id); case _ => false })
        case _ => false
      })
      val literalEnd = last.isInstanceOf[Literal]
      val (sinkCall, kind) = argById.getOrElse(last.id, (last match { case c: Call => c; case e: Expression => e.inCall.l.headOption.getOrElse(last.method.ast.isCall.l.head) }, "?"))
      val methods = els.map(_.method.name).distinct
      val codes = els.map(_.code)
      val sanitizedPath = pathSan.filter(p => codes.exists(_.contains(p)))
      val ids = els.collect { case i: Identifier => i.name; case p: MethodParameterIn => p.name }.toSet
      val sinkLine = sinkCall.lineNumber.getOrElse(Int.MaxValue)
      val fullmatchRe = """^re\.fullmatch\([^,]+,\s*([A-Za-z_]\w*)""".r
      // A guard anywhere on the path's methods counts (the id is checked where it enters, e.g. _find), not only in the sink's method.
      val pathMethods = els.map(_.method).distinct
      val guards = pathMethods.flatMap(_.ast.isCall.l).flatMap { g =>
        val a = guardRe.findFirstMatchIn(g.code).filter(m => ids.contains(m.group(3))).map(_ => "guard:" + g.code.takeWhile(_ != '('))
        val b = fullmatchRe.findFirstMatchIn(g.code).filter(m => ids.contains(m.group(1))).map(_ => "guard:re.fullmatch")
        a.toList ++ b.toList
      }
      // Code for ds-kernel built as `json.dumps(args)` then `{arguments!r}` and `json.loads` in the
      // sandbox: the arguments are one string literal parsed back as data, never executed.
      // Same idea with repr(): a dict rendered as a Python literal, unpacked as keyword data.
      val literalJson = kind == "dscode" && codes.exists(_.contains("json.dumps(")) && els.exists(_.code.contains("!r"))
      val literalRepr = kind == "dscode" && codes.exists(_.contains("repr("))
      val literalTags = (if (literalJson) List("literal:json.dumps+!r") else Nil) ++ (if (literalRepr) List("literal:repr") else Nil)
      val sanitized = (sanitizedPath.map("path:" + _) ++ guards ++ literalTags).distinct
      val formatted = els.exists(e => e.method == sinkCall.method && (e match { case c: Call => formatOps.contains(c.name); case _ => false }))
      val paramTuple = kind == "sql" && !formatted
      val effKind = if (kind == "sql") (if (formatted) "sql-formatted" else "sql-param") else kind
      val srcName = src match { case p: MethodParameterIn => p.name; case n => n.code }
      val srcM = src.method
      if (sibling || literalEnd) counts("dropped|" + (if (literalEnd) "literal" else "sibling-arg")) += 1
      else {
      val key = origin + "|" + effKind + "|" + (if (sanitized.isEmpty) "unsanitized" else "sanitized")
      counts(key) += 1
      val falsePath = methods.contains("quiver_data") && els.exists(_.method.filename.endsWith("feeds.py"))
      if (falsePath) counts("falsepath") += 1
      sb.append(s"""{"origin":"$origin","source_method":"${esc(srcM.name)}","source_file":"${esc(srcM.filename)}","source":"${esc(srcName)}","sink_class":"$effKind","sink_method":"${esc(sinkCall.method.name)}","sink_file":"${esc(sinkCall.method.filename)}","sink_line":$sinkLine,"sink":"${esc(sinkCall.code.take(200))}","formatted":$formatted,"sanitized":"${esc(sanitized.mkString(";"))}","interprocedural":${methods.size > 1},"path_methods":"${esc(methods.mkString(" > "))}","steps":${els.size}}\n""")
      }
    }
  }
  val sinkTrav = allSinkArgs.map(_._1).iterator
  val fUser = allSinkArgs.map(_._1).iterator.reachableByFlows(userSrc.iterator).l
  println("FLOWS_USER " + fUser.size)
  analyse(fUser, "user")
  val fTool = allSinkArgs.map(_._1).iterator.reachableByFlows(toolSrc.iterator).l
  println("FLOWS_TOOL " + fTool.size)
  analyse(fTool, "tool")
  java.nio.file.Files.write(java.nio.file.Paths.get(outFile), sb.toString.getBytes)
  val summary = counts.toList.sortBy(_._1).map { case (k, v) => k + " " + v }.mkString("\n")
  java.nio.file.Files.write(java.nio.file.Paths.get(summaryFile), (summary + "\n").getBytes)
  println(summary)
  println("SOURCES user=" + userSrc.size + " tool=" + toolSrc.size + " WROTE " + outFile)
}
