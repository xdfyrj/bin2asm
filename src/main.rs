use std::fs;
use std::fs::File;
use std::io;
use std::io::Write;
use std::path::PathBuf;

use goblin::elf::{program_header::PT_LOAD, sym, Elf};
use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, NasmFormatter};

const HEXBYTES_COLUMN_BYTE_LENGTH: usize = 10;

struct FuncInfo {
    name: String,
    addr: u64,
    size: u64,
}

/// 바이트 슬라이스를 iced-x86으로 디스어셈블해서 writer에 기록
fn disassemble_bytes_to_writer<W: Write>(
    bytes: &[u8],
    bitness: u32,
    start_ip: u64,
    writer: &mut W,
) -> io::Result<()> {
    let mut decoder = Decoder::with_ip(bitness, bytes, start_ip, DecoderOptions::NONE);

    let mut formatter = NasmFormatter::new();
    formatter.options_mut().set_digit_separator("");
    formatter
        .options_mut()
        .set_first_operand_char_index(10);

    let mut output = String::new();
    let mut instruction = Instruction::default();

    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);

        output.clear();
        formatter.format(&instruction, &mut output);

        let start_index = (instruction.ip() - start_ip) as usize;
        let instr_len = instruction.len() as usize;

        if start_index + instr_len > bytes.len() {
            writeln!(writer, "; [!] Reached end of byte slice")?;
            break;
        }

        let instr_bytes = &bytes[start_index..start_index + instr_len];

        // 한 줄 출력: "IP HEXBYTES  disasm..."
        write!(writer, "{:016X} ", instruction.ip())?;
        for b in instr_bytes {
            write!(writer, "{:02X}", b)?;
        }
        if instr_bytes.len() < HEXBYTES_COLUMN_BYTE_LENGTH {
            for _ in 0..HEXBYTES_COLUMN_BYTE_LENGTH - instr_bytes.len() {
                write!(writer, "  ")?;
            }
        }
        writeln!(writer, " {}", output)?;
    }

    Ok(())
}

/// ELF 가상 주소(va)를 파일 오프셋으로 변환
fn va_to_file_offset(elf: &Elf, va: u64) -> Option<u64> {
    for ph in &elf.program_headers {
        if ph.p_type == PT_LOAD {
            let seg_start = ph.p_vaddr as u64;
            let seg_end = seg_start + ph.p_memsz as u64;
            if va >= seg_start && va < seg_end {
                let offset_in_seg = va - seg_start;
                return Some(ph.p_offset as u64 + offset_in_seg);
            }
        }
    }
    None
}

/// `.text` 섹션의 인덱스, 시작 VA, 크기 찾기
fn find_text_section(elf: &Elf) -> Option<(usize, u64, u64)> {
    for (idx, sh) in elf.section_headers.iter().enumerate() {
        if let Some(name) = elf.shdr_strtab.get_at(sh.sh_name) {
            if name == ".text" {
                let addr = sh.sh_addr as u64;
                let size = sh.sh_size as u64;
                return Some((idx, addr, size));
            }
        }
    }
    None
}

/// `.text` 섹션 안의 모든 함수(Function symbol) 수집 + 크기 추론
fn collect_text_functions(elf: &Elf) -> Vec<FuncInfo> {
    let (text_index, text_addr, text_size) = match find_text_section(elf) {
        Some(t) => t,
        None => return Vec::new(),
    };

    let mut funcs: Vec<FuncInfo> = Vec::new();

    // 1. 심볼 테이블에서 STT_FUNC + .text에 속한 심볼만 수집
    for sym in &elf.syms {
        if sym.st_type() == sym::STT_FUNC
            && sym.st_value != 0
            && (sym.st_shndx as usize) == text_index
        {
            let addr = sym.st_value as u64;
            let name = elf
                .strtab
                .get_at(sym.st_name)
                .unwrap_or("<no-name>")
                .to_string();
            let size = sym.st_size as u64; // 일단 그대로, 나중에 0이면 보정

            funcs.push(FuncInfo { name, addr, size });
        }
    }

    if funcs.is_empty() {
        return funcs;
    }

    // 2. 주소 순으로 정렬
    funcs.sort_by_key(|f| f.addr);

    // 3. size == 0 인 함수는 "다음 함수 주소 or .text 끝"으로 보정
    let text_end = text_addr + text_size;

    let len = funcs.len();
    for i in 0..len {
        if funcs[i].size == 0 {
            let start = funcs[i].addr;
            let end = if i + 1 < len {
                funcs[i + 1].addr
            } else {
                text_end
            };

            if end > start {
                funcs[i].size = end - start;
            }
        }
    }

    funcs
}

/// `.text` 내 모든 함수를 디스어셈블해서 ./out.txt에 기록
fn disassemble_all_text_functions_to_file(elf: &Elf, data: &[u8]) -> io::Result<()> {
    let bitness = if elf.is_64 { 64 } else { 32 };

    let funcs = collect_text_functions(elf);
    if funcs.is_empty() {
        eprintln!("[!] No function symbols found in .text");
        return Ok(());
    }

    let mut out = File::create("out.txt")?;
    writeln!(
        out,
        "; Disassembly of .text functions (ELF{}, total {} funcs)",
        bitness,
        funcs.len()
    )?;

    for f in funcs {
        if f.size == 0 {
            continue;
        }

        // 함수 시작 VA → 파일 오프셋
        let file_off = match va_to_file_offset(elf, f.addr) {
            Some(off) => off,
            None => {
                writeln!(
                    out,
                    "\n; [!] Cannot map function {} at 0x{:016X} to file offset",
                    f.name, f.addr
                )?;
                continue;
            }
        };

        let start = file_off as usize;
        if start >= data.len() {
            writeln!(
                out,
                "\n; [!] Function {} file offset out of range",
                f.name
            )?;
            continue;
        }

        let size = f.size as usize;
        let end = start.saturating_add(size).min(data.len());
        let bytes = &data[start..end];

        // 함수 헤더 출력
        writeln!(
            out,
            "\n; ===== FUNCTION {} @ 0x{:016X}, size {} bytes =====",
            f.name, f.addr, f.size
        )?;

        // 함수 내용 디스어셈블
        disassemble_bytes_to_writer(bytes, bitness, f.addr, &mut out)?;
    }

    Ok(())
}

fn main() -> io::Result<()> {
    // 1. 파일 탐색기 열기
    let file: Option<PathBuf> = rfd::FileDialog::new()
        .set_title("Select the file to disassemble")
        .pick_file();

    let path = match file {
        Some(p) => p,
        None => {
            eprintln!("No file selected");
            return Ok(());
        }
    };

    // 2. 파일을 바이너리로 읽기 (Vec<u8>)
    let data: Vec<u8> = fs::read(&path)?;
    println!("Size of file: {} bytes", data.len());

    if data.len() < 4 {
        eprintln!("File is too small");
        return Ok(());
    }

    // 3. ELF 파싱
    match Elf::parse(&data) {
        Ok(elf) => {
            println!("파일: {:?}", path);
            println!("ELF 헤더: {:#x?}", elf.header);

            // .text의 모든 함수 디스어셈블 → ./out.txt
            disassemble_all_text_functions_to_file(&elf, &data)?;
            println!("Wrote disassembly to ./out.txt");
        }
        Err(err) => {
            eprintln!("ELF parse error: {}", err);
        }
    }

    Ok(())
}
