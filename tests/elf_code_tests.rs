use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use obfuscator_core::{inspector::ElfInspector, obfelf, obfelf_code};

const SAMPLE: &str = r#"
#include <stdio.h>

static __attribute__((naked, noinline)) long independent(
    long a, long b, long c, long d, long e, long f
) {
    __asm__ volatile(
        "mov %rdi, %rax\n\t"
        "mov %rsi, %r10\n\t"
        "mov %rdx, %r11\n\t"
        "mov %rcx, %rsi\n\t"
        "mov %r8, %rcx\n\t"
        "mov %r9, %rdx\n\t"
        "add %r10, %rax\n\t"
        "add %r11, %rax\n\t"
        "add %rsi, %rax\n\t"
        "add %rcx, %rax\n\t"
        "add %rdx, %rax\n\t"
        "ret\n\t"
    );
}

int main(void) {
    printf("%ld\n", independent(1, 2, 3, 4, 5, 6));
    return 0;
}
"#;

fn gcc_available() -> bool {
    Command::new("gcc")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run(path: &PathBuf) -> (String, i32) {
    let Output { stdout, status, .. } = Command::new(path).output().expect("run ELF");
    (
        String::from_utf8_lossy(&stdout).into_owned(),
        status.code().unwrap_or(-1),
    )
}

#[test]
fn elf_machine_code_is_mutated_and_execution_is_preserved() {
    if !gcc_available() {
        eprintln!("gcc недоступен — интеграционный тест пропущен");
        return;
    }

    let dir = std::env::temp_dir().join("obf_elf_instruction_test");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let c_path = dir.join("sample.c");
    let original_path = dir.join("sample");
    let transformed_path = dir.join("sample_obf");
    fs::write(&c_path, SAMPLE).unwrap();

    let build = Command::new("gcc")
        .args(["-O0", "-g", "-fno-pie", "-no-pie", "-o"])
        .arg(&original_path)
        .arg(&c_path)
        .output()
        .expect("gcc");
    assert!(
        build.status.success(),
        "gcc failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let original = fs::read(&original_path).unwrap();
    let inspector =
        ElfInspector::parse(&original_path.to_string_lossy(), &original).unwrap();
    let candidate = inspector
        .candidates()
        .into_iter()
        .find(|c| c.name == "independent")
        .expect("local function symbol must be found");

    let a = obfelf_code::obfuscate(original.clone(), &[candidate.clone()], Some("independent"), Some(0))
        .unwrap();
    let b = obfelf_code::obfuscate(original.clone(), &[candidate.clone()], Some("independent"), Some(0))
        .unwrap();
    assert_eq!(a.new_bytes, b.new_bytes, "same seed must be reproducible");
    assert!(a.swapped_pairs >= 1, "at least one independent MOV pair should be swapped");

    let different = obfelf_code::obfuscate(
        original.clone(),
        &[candidate.clone()],
        Some("independent"),
        Some(3),
    )
    .unwrap();
    assert_ne!(a.new_bytes, different.new_bytes, "chosen seeds should produce different code variants");

    // Прогоняем и дополнительный ELF-этап: он не должен перезаписать
    // диапазон функции, который уже изменил машинный движок.
    let final_elf = obfelf::obfuscate(a.new_bytes.clone(), &[candidate.clone()], Some(0))
        .unwrap();
    fs::write(&transformed_path, &final_elf.new_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&transformed_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let (stdout_original, code_original) = run(&original_path);
    let (stdout_transformed, code_transformed) = run(&transformed_path);
    assert_eq!(code_original, 0);
    assert_eq!(stdout_original, "21\n");
    assert_eq!(
        (stdout_original, code_original),
        (stdout_transformed, code_transformed),
        "program output/exit status must remain unchanged"
    );

    let start = candidate.file_offset as usize;
    let end = start + candidate.size as usize;
    assert_ne!(
        &original[start..end],
        &final_elf.new_bytes[start..end],
        "the selected function's machine instructions must actually change"
    );

    let _ = fs::remove_dir_all(&dir);
}
