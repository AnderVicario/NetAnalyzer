// Top-level build file where you can add configuration options common to all sub-projects/modules.
plugins {
    alias(libs.plugins.android.application) apply false
}

tasks.register<Exec>("labBenchmark") {
    group = "verification"
    description = "Runs the Docker macvlan lab benchmark on the connected Android device."
    val cmd = mutableListOf(file("docker-lab/run_benchmark.sh").absolutePath)
    if (project.hasProperty("profile")) {
        cmd.addAll(listOf("--profile", project.property("profile").toString()))
    }
    if (project.hasProperty("keepLab") && project.property("keepLab").toString().toBoolean()) {
        cmd.add("--keep-lab")
    }
    if (project.hasProperty("skipUnitTests") && project.property("skipUnitTests").toString().toBoolean()) {
        cmd.add("--skip-unit-tests")
    }
    if (project.hasProperty("skipNmap") && project.property("skipNmap").toString().toBoolean()) {
        cmd.add("--skip-nmap")
    }
    workingDir = rootDir
    commandLine(cmd)
}