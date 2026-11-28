@main def main(cpgFile: String) = { importCpg(cpgFile); println("METHODS " + cpg.method.isExternal(false).size) }
