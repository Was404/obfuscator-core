//! Консервативная мутация машинного кода внутри ELF x86-64.
//!
//! Первая версия намеренно НЕ перемещает инструкции и не меняет их длину.
//! Она ищет только пары независимых `mov r64, r64` внутри функций,
//! полностью декодируемых функций и меняет местами независимые MOV внутри
//! линейных участков между инструкциями управления потоком.
//! Это меняет реальное содержимое .text, но сохраняет все смещения,
//! адреса переходов и таблицы релокаций.
//!
//! Ограничения:
//! - ELF64 little-endian x86-64, ET_EXEC/ET_DYN;
//! - только определённые символы STT_FUNC из .symtab с известным размером;
//! - секция должна быть SHT_PROGBITS + SHF_EXECINSTR и не SHF_WRITE;
//! - вся функция должна декодироваться без ошибок;
//! - функция должна полностью декодироваться; пары MOV выбираются только
//!   внутри линейных участков, не пересекающих инструкции управления потоком;
//! - прямые переходы внутрь переставляемой пары запрещены; косвенные переходы
//!   консервативно приводят к отказу от функции;
//! - переставляются только независимые MOV 64-bit GPR -> GPR одинаковой длины.
//!
//! Это не универсальный бинарный переписчик. Адресуемые извне внутренние
//! метки, self-modifying code, чтение кода как данных и асинхронное
//! наблюдение регистров (например, signal handler с ucontext) остаются
//! ограничениями статической мутации. Для произвольных ELF без символов
//! и метаданных модуль отказывается от преобразования.

use std::collections::HashSet;

use goblin::elf::Elf;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

use crate::inspector::Candidate;
use crate::obfsource::{random_seed, Rng};

const EM_X86_64: u16 = 62;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const SHT_PROGBITS: u32 = 1;
const SHF_WRITE: u64 = 0x1;
const SHF_EXECINSTR: u64 = 0x4;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 0x1;
const MAX_FUNCTION_SIZE: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CodeObfResult {
    pub new_bytes: Vec<u8>,
    pub seed: u64,
    pub functions_scanned: usize,
    pub functions_transformed: usize,
    pub swapped_pairs: usize,
    pub skipped: Vec<String>,
}

#[derive(Clone, Copy)]
struct SectionInfo {
    addr: u64,
    offset: u64,
    size: u64,
    flags: u64,
    ty: u32,
}

#[derive(Clone, Copy)]
struct MovRegs {
    dst: Register,
    src: Register,
}

#[derive(Clone, Copy)]
struct Decoded {
    offset: usize,
    len: usize,
    flow: FlowControl,
    mnemonic: Mnemonic,
    mov: Option<MovRegs>,
}

fn read_u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    let v = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([v[0], v[1]]))
}

fn canonical_gpr64(reg: Register) -> Option<Register> {
    if !reg.is_gpr() || reg.size() != 8 {
        return None;
    }
    let full = reg.full_register();
    // Не трогаем стековый/кадровый указатели и instruction pointer.
    if matches!(full, Register::RSP | Register::RBP | Register::RIP) {
        return None;
    }
    Some(full)
}

fn mov_register_pair(
    instruction: &iced_x86::Instruction,
) -> Option<MovRegs> {
    if instruction.is_invalid()
        || instruction.mnemonic() != Mnemonic::Mov
        || instruction.op_count() != 2
        || instruction.op0_kind() != OpKind::Register
        || instruction.op1_kind() != OpKind::Register
        || instruction.flow_control() != FlowControl::Next
        || instruction.has_lock_prefix()
        || instruction.has_rep_prefix()
        || instruction.has_repne_prefix()
        || instruction.has_segment_prefix()
    {
        return None;
    }

    let dst = canonical_gpr64(instruction.op0_register())?;
    let src = canonical_gpr64(instruction.op1_register())?;
    if dst == src {
        return None;
    }
    Some(MovRegs { dst, src })
}

fn independent(a: MovRegs, b: MovRegs) -> bool {
    // Полный набор регистров двух инструкций не пересекается:
    // ни RAW, ни WAR, ни WAW-зависимости между MOV.
    a.dst != b.dst && a.dst != b.src && a.src != b.dst && a.src != b.src
}

/// Декодирует целую функцию и переставляет независимые пары MOV.
///
/// В отличие от первой версии, наличие CALL/Jcc/JMP/RET не запрещает
/// обработку всей функции: переставляются только соседние MOV внутри
/// линейного участка. Длины инструкций обязаны совпадать, а прямой
/// переход не должен попадать внутрь переставляемой пары.
fn transform_function(code: &[u8], ip: u64, rng: &mut Rng) -> Option<(Vec<u8>, usize)> {
    if code.is_empty() || code.len() as u64 > MAX_FUNCTION_SIZE {
        return None;
    }

    let function_end = ip.checked_add(code.len() as u64)?;
    let mut decoder = Decoder::with_ip(64, code, ip, DecoderOptions::NONE);
    let mut instructions = Vec::new();
    let mut direct_targets = HashSet::new();
    let mut cursor = 0usize;

    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() || instruction.len() == 0 {
            return None;
        }
        let len = instruction.len() as usize;
        let flow = instruction.flow_control();

        // Косвенный JMP может передать управление в произвольную точку
        // функции. Без полноценного анализа таблиц переходов безопасно
        // менять порядок инструкций в такой функции нельзя.
        if matches!(flow, FlowControl::IndirectBranch | FlowControl::IndirectCall) {
            return None;
        }

        // Собираем цели прямых CALL/JMP/Jcc. Если цель попадает во вторую
        // инструкцию пары (или внутрь её байтов), такую пару не переставляем.
        if matches!(
            instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        ) {
            let target = instruction.near_branch_target();
            if target >= ip && target < function_end {
                direct_targets.insert((target - ip) as usize);
            }
        }

        let mov = mov_register_pair(&instruction);
        instructions.push(Decoded {
            offset: cursor,
            len,
            flow,
            mnemonic: instruction.mnemonic(),
            mov,
        });
        cursor = cursor.checked_add(len)?;
    }

    // Не допускаем обрезанные инструкции или неполное покрытие диапазона.
    if cursor != code.len() || instructions.is_empty() {
        return None;
    }

    // После первого RET обычно расположен выравнивающий хвост или данные.
    // Не трогаем его, но допускаем ветвления и вызовы до точки возврата.
    let scan_end = instructions
        .iter()
        .position(|ins| ins.flow == FlowControl::Return)
        .unwrap_or(instructions.len());

    let mut output = code.to_vec();
    let mut eligible_pairs = Vec::new();
    let mut i = 0usize;

    while i + 1 < scan_end {
        let a = instructions[i];
        let b = instructions[i + 1];

        let adjacent_linear_movs = a.flow == FlowControl::Next
            && b.flow == FlowControl::Next
            && a.mov.is_some()
            && b.mov.is_some()
            && a.len == b.len
            && b.offset == a.offset + a.len;

        if adjacent_linear_movs {
            let ra = a.mov.unwrap();
            let rb = b.mov.unwrap();
            // Цель на первой инструкции допустима: независимые MOV дают
            // одинаковое итоговое состояние регистров. Цель во вторую
            // инструкцию или внутрь пары делает перестановку небезопасной.
            let target_inside_pair = direct_targets.iter().any(|&target| {
                target > a.offset && target < b.offset + b.len
            });

            if independent(ra, rb) && !target_inside_pair {
                eligible_pairs.push((a, b));
                i += 2;
                continue;
            }
        }
        i += 1;
    }

    if eligible_pairs.is_empty() {
        return Some((output, 0));
    }

    // Одна пара выбирается обязательно. Остальные получают дополнительную
    // случайную мутацию. Длины не меняются, поэтому смещения ELF стабильны.
    let forced = rng.range(0, eligible_pairs.len() as u64 - 1) as usize;
    let mut swaps = 0usize;
    for (index, (a, b)) in eligible_pairs.iter().enumerate() {
        if index == forced || (rng.next_u64() & 1) == 1 {
            let left = code[a.offset..a.offset + a.len].to_vec();
            let right = code[b.offset..b.offset + b.len].to_vec();
            output[a.offset..a.offset + a.len].copy_from_slice(&right);
            output[b.offset..b.offset + b.len].copy_from_slice(&left);
            swaps += 1;
        }
    }

    Some((output, swaps))
}

/// Преобразует выбранную функцию (`only_function = Some(name)`) либо все
/// подходящие локальные функции (`None`). Возвращает файл с теми же
/// длинами секций и теми же смещениями: инструкции только переставляются
/// внутри исходных фиксированных диапазонов.
pub fn obfuscate(
    bytes: Vec<u8>,
    candidates: &[Candidate],
    only_function: Option<&str>,
    seed: Option<u64>,
) -> Result<CodeObfResult, String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return Err("входной файл не является ELF".into());
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err("машинная мутация поддерживает только ELF64 little-endian".into());
    }
    if read_u16_le(&bytes, 18) != Some(EM_X86_64) {
        return Err("машинная мутация поддерживает только архитектуру x86-64".into());
    }
    let file_type = read_u16_le(&bytes, 16);
    if file_type != Some(ET_EXEC) && file_type != Some(ET_DYN) {
        return Err("поддерживаются только ELF ET_EXEC и ET_DYN".into());
    }

    let (sections, eligible_symbols, executable_loads) = {
        let elf = Elf::parse(&bytes).map_err(|e| format!("не удалось разобрать ELF: {e}"))?;
        if !elf.is_64 {
            return Err("ожидался ELF64".into());
        }

        let sections = elf
            .section_headers
            .iter()
            .map(|s| SectionInfo {
                addr: s.sh_addr,
                offset: s.sh_offset,
                size: s.sh_size,
                flags: s.sh_flags,
                ty: s.sh_type,
            })
            .collect::<Vec<_>>();

        // Инспектор может находить функции с любой допустимой привязкой,
        // но для байтовой мутации принимаем только реальные определения
        // STT_FUNC из .symtab. Глобальность/weak-привязка не мешает
        // перестановке независимых инструкций внутри тела функции.
        let eligible_symbols = elf
            .syms
            .iter()
            .filter(|s| {
                let binding = s.st_info >> 4;
                let symbol_type = s.st_info & 0x0f;

                // STB_LOCAL=0, STB_GLOBAL=1, STB_WEAK=2.
                let valid_binding = matches!(binding, 0 | 1 | 2);
                // STT_FUNC=2; st_shndx=0 означает SHN_UNDEF.
                valid_binding && symbol_type == 2 && s.st_shndx != 0 && s.st_size > 0
            })
            .map(|s| (s.st_value, s.st_size))
            .collect::<HashSet<_>>();

        let executable_loads = elf
            .program_headers
            .iter()
            .filter(|p| p.p_type == PT_LOAD && p.p_flags & PF_X != 0)
            .map(|p| (p.p_offset, p.p_filesz, p.p_vaddr, p.p_memsz))
            .collect::<Vec<_>>();

        (sections, eligible_symbols, executable_loads)
    };

    let seed = seed.unwrap_or_else(random_seed);
    let mut rng = Rng(seed);
    let mut output = bytes;
    let mut scanned = 0usize;
    let mut transformed = 0usize;
    let mut swapped_pairs = 0usize;
    let mut skipped = Vec::new();
    let mut seen_ranges = HashSet::new();
    let mut ranges: Vec<&Candidate> = candidates
        .iter()
        .filter(|c| only_function.map_or(true, |name| c.name == name))
        .collect();

    if let Some(name) = only_function {
        if !ranges.iter().any(|c| c.name == name) {
            return Err(format!("функция «{name}» отсутствует среди ELF-кандидатов"));
        }
    } else {
        ranges.sort_by_key(|c| (c.file_offset, c.size));
    }

    let mut accepted: Vec<(usize, usize)> = Vec::new();
    for candidate in ranges {
        scanned += 1;
        if candidate.size == 0 || candidate.size > MAX_FUNCTION_SIZE {
            skipped.push(format!("{}: недопустимый размер функции", candidate.name));
            continue;
        }
        let Some(section) = sections.get(candidate.section_index).copied() else {
            skipped.push(format!("{}: неверный индекс секции", candidate.name));
            continue;
        };
        if section.ty != SHT_PROGBITS
            || section.flags & SHF_EXECINSTR == 0
            || section.flags & SHF_WRITE != 0
        {
            skipped.push(format!("{}: секция не является неизменяемым исполняемым PROGBITS", candidate.name));
            continue;
        }
        if !candidate.from_symtab
            || !eligible_symbols.contains(&(candidate.addr, candidate.size))
        {
            skipped.push(format!(
                "{}: отсутствует подходящий определённый STT_FUNC в .symtab",
                candidate.name
            ));
            continue;
        }

        let Some(end_addr) = candidate.addr.checked_add(candidate.size) else {
            skipped.push(format!("{}: переполнение адресного диапазона", candidate.name));
            continue;
        };
        let Some(end_off) = candidate.file_offset.checked_add(candidate.size) else {
            skipped.push(format!("{}: переполнение файлового диапазона", candidate.name));
            continue;
        };
        let expected_off = section
            .offset
            .checked_add(candidate.addr.saturating_sub(section.addr));
        if candidate.addr < section.addr
            || end_addr > section.addr.saturating_add(section.size)
            || expected_off != Some(candidate.file_offset)
            || end_off > output.len() as u64
        {
            skipped.push(format!("{}: диапазон функции не совпадает с секцией", candidate.name));
            continue;
        }

        let mapped_executable = executable_loads.iter().any(
            |&(off, filesz, vaddr, memsz)| {
                candidate.file_offset >= off
                    && candidate.addr >= vaddr
                    && candidate.file_offset - off == candidate.addr - vaddr
                    && end_off <= off.saturating_add(filesz)
                    && end_addr <= vaddr.saturating_add(memsz)
            },
        );
        if !mapped_executable {
            skipped.push(format!("{}: функция не лежит в исполняемом PT_LOAD", candidate.name));
            continue;
        }

        let Ok(start) = usize::try_from(candidate.file_offset) else {
            skipped.push(format!("{}: смещение не помещается в адресное пространство", candidate.name));
            continue;
        };
        let Ok(end) = usize::try_from(end_off) else {
            skipped.push(format!("{}: конец диапазона не помещается в адресное пространство", candidate.name));
            continue;
        };
        if !seen_ranges.insert((start, end)) {
            continue;
        }
        if accepted.iter().any(|&(a, b)| start < b && a < end) {
            skipped.push(format!("{}: диапазон пересекается с другой функцией", candidate.name));
            continue;
        }
        accepted.push((start, end));

        let Some((mutated, swaps)) =
            transform_function(&output[start..end], candidate.addr, &mut rng)
        else {
            skipped.push(format!("{}: функция не соответствует безопасному линейному профилю", candidate.name));
            continue;
        };

        if swaps > 0 {
            output[start..end].copy_from_slice(&mutated);
            transformed += 1;
            swapped_pairs += swaps;
        } else {
            skipped.push(format!("{}: независимых MOV-пар для перестановки не найдено/не выбрано", candidate.name));
        }
    }

    Ok(CodeObfResult {
        new_bytes: output,
        seed,
        functions_scanned: scanned,
        functions_transformed: transformed,
        swapped_pairs,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // mov rax,rdi; mov rdx,rsi; add rax,rdx; ret
    const STRAIGHT_LINE: &[u8] = &[
        0x48, 0x89, 0xF8, // mov rax,rdi
        0x48, 0x89, 0xF2, // mov rdx,rsi
        0x48, 0x01, 0xD0, // add rax,rdx
        0xC3,             // ret
    ];

    #[test]
    fn swaps_independent_equal_length_movs_deterministically() {
        let mut a_rng = Rng(0);
        let mut b_rng = Rng(0);
        let (a, count_a) = transform_function(STRAIGHT_LINE, 0x401000, &mut a_rng).unwrap();
        let (b, count_b) = transform_function(STRAIGHT_LINE, 0x401000, &mut b_rng).unwrap();
        assert_eq!(a, b);
        assert_eq!(count_a, 1);
        assert_eq!(count_b, 1);
        assert_ne!(a, STRAIGHT_LINE);
        assert_eq!(&a[..3], &STRAIGHT_LINE[3..6]);
        assert_eq!(&a[3..6], &STRAIGHT_LINE[..3]);
    }

    #[test]
    fn swaps_movs_before_a_conditional_branch() {
        // mov rax,rdi; mov rdx,rsi; test edi,edi; je ret; ret
        let code = [
            0x48, 0x89, 0xF8,
            0x48, 0x89, 0xF2,
            0x85, 0xFF,
            0x74, 0x00,
            0xC3,
        ];
        let mut rng = Rng(0);
        let (out, count) = transform_function(&code, 0x1000, &mut rng).unwrap();
        assert_eq!(count, 1);
        assert_eq!(&out[..3], &code[3..6]);
        assert_eq!(&out[3..6], &code[..3]);
    }

    #[test]
    fn does_not_swap_when_branch_targets_second_mov() {
        // mov rax,rdi; mov rdx,rsi; jmp to second MOV; ret
        let code = [
            0x48, 0x89, 0xF8,
            0x48, 0x89, 0xF2,
            0xEB, 0xFB,
            0xC3,
        ];
        let mut rng = Rng(0);
        let (out, count) = transform_function(&code, 0x1000, &mut rng).unwrap();
        assert_eq!(count, 0);
        assert_eq!(out, code);
    }

    #[test]
    fn finds_mov_pair_after_an_unrelated_instruction() {
        // nop; mov rax,rdi; mov rdx,rsi; ret
        let code = [
            0x90,
            0x48, 0x89, 0xF8,
            0x48, 0x89, 0xF2,
            0xC3,
        ];
        let mut rng = Rng(0);
        let (out, count) = transform_function(&code, 0x1000, &mut rng).unwrap();
        assert_eq!(count, 1);
        assert_eq!(out[0], code[0]);
        assert_eq!(&out[1..4], &code[4..7]);
        assert_eq!(&out[4..7], &code[1..4]);
    }

    #[test]
    fn rejects_dependent_movs() {
        // mov rax,rdi; mov rdi,rsi; ret: second reads/writes a register
        // touched by the first, so reordering is not permitted.
        let code = [
            0x48, 0x89, 0xF8,
            0x48, 0x89, 0xF7,
            0xC3,
        ];
        let mut rng = Rng(0);
        let (out, count) = transform_function(&code, 0x1000, &mut rng).unwrap();
        assert_eq!(out, code);
        assert_eq!(count, 0);
    }

    #[test]
    fn rejects_incomplete_instruction_stream() {
        let code = [0x48, 0x89]; // truncated MOV
        let mut rng = Rng(0);
        assert!(transform_function(&code, 0x1000, &mut rng).is_none());
    }
}
