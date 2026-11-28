use std::process::Command;

fn f(path: &str) {
    // ruleid: shell-command
    Command::new("sh").arg("-c").arg(format!("ls {path}")).status().unwrap();
    // ruleid: shell-command
    Command::new("/bin/bash").arg("-c").arg("ls").status().unwrap();
    // ok: shell-command
    Command::new("ls").arg("--").arg(path).status().unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child() {
        // ok: shell-command
        Command::new("sh").args(["-c", "exit 7"]).status().unwrap();
    }
}
