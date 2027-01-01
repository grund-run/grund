#[derive(Debug, Clone, Copy)]
pub(super) struct Block {
    start: usize,
    end: usize,
    indent: usize,
    step: usize,
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn content(line: &str) -> bool {
    let line = line.trim();
    !line.is_empty() && !line.starts_with('#')
}

fn key(line: &str) -> Option<(&str, bool)> {
    let (key, rest) = line.trim().split_once(':')?;
    let rest = rest.trim();
    Some((key, rest.is_empty() || rest.starts_with('#')))
}

fn is_parent(line: &str, name: &str) -> bool {
    content(line) && key(line) == Some((name, true))
}

fn end(lines: &[&str], from: usize, base: usize) -> usize {
    let mut last = from;
    for (i, line) in lines.iter().enumerate().skip(from + 1) {
        if !content(line) {
            continue;
        }
        if indent(line) <= base {
            break;
        }
        last = i;
    }
    last + 1
}

fn child_indent(lines: &[&str], from: usize, end: usize) -> Option<usize> {
    let mut children = lines[from + 1..end].iter().filter(|line| content(line));
    children.next().map(|line| indent(line))
}

fn child(lines: &[&str], parent: usize, name: &str) -> Option<usize> {
    let end = end(lines, parent, indent(lines[parent]));
    let level = child_indent(lines, parent, end)?;
    let mut range = parent + 1..end;
    range.find(|&i| indent(lines[i]) == level && is_parent(lines[i], name))
}

pub(super) fn service(lines: &[&str], name: &str) -> Option<Block> {
    let services = lines.iter().position(|line| is_parent(line, "services"))?;
    let start = child(lines, services, name)?;
    let end = end(lines, start, indent(lines[start]));
    let indent_of = child_indent(lines, start, end)?;
    let step = indent_of
        .checked_sub(indent(lines[start]))
        .filter(|&s| s > 0)?;
    Some(Block {
        start,
        end,
        indent: indent_of,
        step,
    })
}

fn volumes(lines: &[&str], block: Block) -> Option<Option<usize>> {
    let mut range = block.start + 1..block.end;
    let found = range.find(|&i| {
        indent(lines[i]) == block.indent && key(lines[i]).is_some_and(|(k, _)| k == "volumes")
    });
    match found {
        Some(i) if !is_parent(lines[i], "volumes") => None,
        found => Some(found),
    }
}

fn joined(lines: Vec<String>) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

pub(super) fn insert(
    lines: &[&str],
    block: Block,
    mount: &str,
    fields: &[(&str, String)],
) -> Option<String> {
    let mut out: Vec<String> = lines.iter().map(|line| line.to_string()).collect();
    let (at, entry) = match volumes(lines, block)? {
        Some(v) => {
            let end = end(lines, v, block.indent);
            let entry = child_indent(lines, v, end).unwrap_or(block.indent + block.step);
            (end, entry)
        }
        None => {
            out.insert(block.end, format!("{}volumes:", " ".repeat(block.indent)));
            (block.end + 1, block.indent + block.step)
        }
    };
    let field = " ".repeat(entry + block.step);
    let mut added = vec![format!("{}{mount}:", " ".repeat(entry))];
    added.extend(fields.iter().map(|(k, v)| format!("{field}{k}: {v}")));
    out.splice(at..at, added);
    Some(joined(out))
}

pub(super) fn remove(lines: &[&str], block: Block, mount: &str) -> Option<String> {
    let v = volumes(lines, block)??;
    let last = end(lines, v, block.indent);
    let level = child_indent(lines, v, last)?;
    let mut range = v + 1..last;
    let entry = range
        .find(|&i| indent(lines[i]) == level && key(lines[i]).is_some_and(|(k, _)| k == mount))?;
    let entry_end = end(lines, entry, level);
    let others = (v + 1..last)
        .filter(|i| !(entry..entry_end).contains(i))
        .any(|i| content(lines[i]));
    let cut = if others {
        entry..entry_end
    } else {
        v..entry_end
    };
    let out = lines.iter().enumerate().filter(|(i, _)| !cut.contains(i));
    Some(joined(out.map(|(_, line)| line.to_string()).collect()))
}
