import python

from Function f, string kind
where
  f.getLocation().getFile().getRelativePath().matches("bridge/%") and
  (f.isLambda() and kind = "lambda" or
   f.getDefinition() instanceof FunctionExpr and kind = "named" or
   not f.isLambda() and not f.getDefinition() instanceof FunctionExpr and kind = "synthetic")
select f.getLocation().getFile().getRelativePath(), f.getLocation().getStartLine(), f.getName(), kind,
  f.getQualifiedName()
