# SPDX-License-Identifier: Apache-2.0
"""Render compact, deterministic small multiples without a plotting dependency."""
from html import escape
from math import ceil, floor, log10

INK, MUTED, GUIDE = '#142f46', '#445d70', '#dce5ea'
PALETTE = ('#006caa', '#c45114')
PANELS = (
    ('throughput_ops_s', 'Throughput', 'ops/s'),
    ('p95_ms', 'P95 latency', 'ms'),
    ('process_cpu_pct', 'Process CPU', '%'),
    ('rss_max_mib', 'Sampled RSS', 'MiB'),
)


def text(x, y, value, size=18, color=INK, anchor='start', weight=400):
    return (f'<text x="{x:.1f}" y="{y:.1f}" fill="{color}" font-size="{size}" '
            f'font-weight="{weight}" text-anchor="{anchor}">{escape(str(value))}</text>')


def line(x1, y1, x2, y2, color=GUIDE, width=1.2, dash=''):
    pattern = f' stroke-dasharray="{dash}"' if dash else ''
    return (f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="{color}" stroke-width="{width}"{pattern}/>')


def dot(x, y, i):
    style = f'fill="{PALETTE[i]}" stroke="white" stroke-width="1.6"'
    if not i:
        return f'<circle cx="{x:.1f}" cy="{y:.1f}" r="6.1" {style}/>'
    return f'<path d="M{x:.1f} {y-7.4:.1f}l7.4 7.4 -7.4 7.4 -7.4 -7.4Z" {style}/>'


def scale(peak):
    raw = peak * 1.045 / 4
    unit = 10 ** floor(log10(raw))
    step = next(x * unit for x in (1, 1.25, 1.5, 2, 2.5, 3, 4, 5, 6, 7.5, 8, 10)
                if x * unit >= raw)
    return step, ceil(peak * 1.045 / step)


def points(coords):
    return ' '.join(f'{x:.1f},{y:.1f}' for x, y in coords)


def panel(x, y, metric, name, unit, series, labels):
    # The shared categories are deliberately equidistant, even for 1 -> 8.
    width, height = 381, 180
    x += 77
    y += 56
    xs = [x + j * width / (len(labels)-1) for j in range(len(labels))]
    peak = max(point[metric][2] for group in series for point in group)
    step, n = scale(peak)
    def ordinate(v):
        return y + height * (1 - v / (n * step))

    out = [text(x-58, y-24, name, 22, weight=700),
           text(x+width, y-24, unit, 19, MUTED, 'end')]
    for i in range(n + 1):
        yy = ordinate(i * step)
        out += [line(x, yy, x + width, yy, GUIDE if i else '#92a6b4'),
                text(x-13, yy+6, f'{i*step:,g}', 17, MUTED, 'end')]
    for xx, label in zip(xs, labels):
        out += [line(xx, y+height, xx, y+height+5, '#92a6b4'),
                text(xx, y+height+26, label, 18, MUTED, 'middle')]

    # Put the ranges behind both traces so neither line masks the other.
    for i, group in enumerate(series):
        upper = [(u, ordinate(p[metric][2])) for u, p in zip(xs, group)]
        lower = [(u, ordinate(p[metric][0])) for u, p in zip(xs, group)]
        out.append(f'<polygon fill="{PALETTE[i]}" fill-opacity=".115" '
                   f'points="{points(upper + lower[::-1])}"/>')
    ends = []
    for i, group in enumerate(series):
        path = [(u, ordinate(p[metric][1])) for u, p in zip(xs, group)]
        dashed = ' stroke-dasharray="9 5"' if i else ''
        out.append(f'<polyline points="{points(path)}" stroke="{PALETTE[i]}" '
                   f'stroke-width="3.4" fill="none"{dashed}/>')
        out.extend(dot(u, v, i) for u, v in path)
        ends.append((path[-1][1], i, group[-1][metric][1]))
    (top, a, va), (bottom, b, vb) = sorted(ends)
    shift = max(0, (24 - bottom + top) / 2)
    for actual, target, i, value in ((top, top-shift, a, va), (bottom, bottom+shift, b, vb)):
        target = min(y+height+3, max(y-4, target))
        fmt = ',.2f' if value < 10 else ',.1f'
        out += [line(xs[-1]+8, actual, xs[-1]+22, target, PALETTE[i], 1.5),
                text(xs[-1]+28, target+6, format(value, fmt), 18, PALETTE[i], weight=700)]
    return out


def chart(title, series, labels, names=('Rust QVL', 'DCAP FFI'), panels=PANELS):
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="1160" height="692" '
           'viewBox="0 0 1160 692" role="img">',
           f'<title>{escape(title)}</title>',
           '<desc>Each point is the median of three trials. Shading spans the minimum '
           'and maximum. Categories are equally spaced.</desc>',
           '<rect width="1160" height="692" fill="white"/>',
           '<g font-family="Arial, Helvetica, sans-serif" font-variant="tabular-nums">',
           text(26, 39, title, 24, weight=700)]
    for i, name in enumerate(names):
        x = 785 + 180 * i
        out += [line(x, 31, x+44, 31, PALETTE[i], 3.4, '9 5' if i else ''),
                dot(x+22, 31, i), text(x+55, 38, name, 19, weight=700)]
    out += [line(26, 60, 1134, 60), line(580, 83, 580, 622)]
    for j, spec in enumerate(panels):
        out.extend(panel(8+580*(j % 2), 74+285*(j // 2), *spec, series, labels))
    out += [line(26, 642, 1134, 642),
            text(26, 674, 'Concurrent workers', 18, MUTED),
            text(1134, 674, 'Median of 3 runs   /   band: min–max', 18, MUTED, 'end'),
            '</g>', '</svg>']
    return '\n'.join(out) + '\n'


def overview(rows):
    """Paired bars, linear zero baseline, exact values aligned at right."""
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 660" '
           'width="1160" height="660" role="img">',
           '<title>Throughput at eight workers, median of three trials</title>',
           '<rect width="1160" height="660" fill="white"/>',
           '<g font-family="Arial, Helvetica, sans-serif">',
           text(24, 41, 'TDX   /   Throughput at 8 concurrent workers', 25, weight=700),
           text(1130, 40, 'Successful operations per second', 19, MUTED, 'end'),
           line(24, 62, 1136, 62)]
    left, right = 335, 855
    step, ticks = scale(max(max(rates) for _, rates in rows))
    for i in range(ticks + 1):
        x = left + (right-left) * i / ticks
        out += [text(x, 98, f'{step*i:,.0f}', 17, MUTED, 'middle'),
                line(x, 112, x, 608, GUIDE)]
    for i, label in enumerate(('Rust QVL', 'DCAP FFI')):
        out.append(text(1012+120*i, 98, label, 19, PALETTE[i], 'end', 700))
    for j, (label, rates) in enumerate(rows):
        y = 142+j*62
        if j in (2, 4, 6):
            out.append(line(24, y-31, 1136, y-31))
        out.append(text(24, y+7, label, 19, weight=600))
        for i, rate in enumerate(rates):
            width = (right-left) * rate / (step*ticks)
            out += [f'<rect x="{left}" y="{y-16+i*18}" width="{width:.2f}" height="14" '
                    f'fill="{PALETTE[i]}"/>',
                    text(1012+120*i, y+7, f'{rate:,.2f}', 19, PALETTE[i], 'end', 700)]
    out += [line(24, 615, 1136, 615),
            text(24, 644, 'Median of 3 runs', 18, MUTED),
            text(1132, 644, 'GET only reuses prior authorization. No new quote is verified.', 18, MUTED, 'end'),
            '</g>', '</svg>']
    return '\n'.join(out) + '\n'


def stability(series, duration):
    """Show deviations from each backend's own mean on a shared vertical scale."""
    traces = []
    for values in series:
        avg = sum(values) / len(values)
        traces.append([100 * (v / avg - 1) for v in values])
    limit = max(1, ceil(max(abs(v) for trace in traces for v in trace)))
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 390" '
           f'width="1160" height="390" role="img"><title>Throughput variation over {duration} seconds</title>',
           '<rect width="1160" height="390" fill="white"/>',
           '<g font-family="Arial, Helvetica, sans-serif">',
           text(24, 40, 'REST AS   /   8 workers   /   Rotating 32 quotes', 24, weight=700),
           line(24, 60, 1136, 60),
           text(24, 89, 'Completed operations per second relative to each mean', 18, MUTED)]
    def x(sec):
        return 84 + 1028 * (sec-1) / (duration-1)

    for tick in (-1, -.5, 0, .5, 1):
        y = 214 - 102 * tick
        out += [line(84, y, 1112, y, GUIDE if tick else '#8094a2'),
                text(70, y+6, f'{tick*limit:g}%', 18, MUTED, 'end')]
    for sec in [1, *range(10, duration, 10), duration]:
        out.append(text(x(sec), 343, sec, 18, MUTED, 'middle'))
    for i, name in enumerate(('Rust QVL', 'DCAP FFI')):
        coords = [(x(j+1), 214 - 102 * v / limit) for j, v in enumerate(traces[i])]
        dashed = ' stroke-dasharray="8 4"' if i else ''
        out += [dot(810 + i*180, 32, i), text(830 + i*180, 39, name, 19, weight=700),
                f'<polyline points="{points(coords)}" stroke="{PALETTE[i]}" '
                f'stroke-width="2.7" fill="none"{dashed}/>']
        out.extend(dot(u, v, i) for u, v in coords[::5])
    out += [text(598, 376, 'Elapsed time (s)', 18, MUTED, 'middle'), '</g>', '</svg>']
    return '\n'.join(out) + '\n'


def deployment(changes):
    """Throughput differences with the built-in AS as the zero reference."""
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 445" '
           'width="1160" height="445" role="img">',
           '<title>Throughput change with a local gRPC AS compared with the built-in AS</title>',
           '<rect width="1160" height="445" fill="white"/>',
           '<g font-family="Arial, Helvetica, sans-serif">',
           text(24, 40, 'KBS   /   Local gRPC vs. built-in AS', 24, weight=700),
           text(1136, 40, 'Change in successful operations per second', 18, MUTED, 'end'),
           line(24, 60, 1136, 60), line(580, 82, 580, 420)]
    lo = min(min(x) for x in changes)
    hi = max(max(x) for x in changes)
    step = max(10, 10 * ceil((max(0, hi) - min(0, lo))/40))
    low = min(-1, floor(lo / step))
    high = max(1, ceil(hi / step))
    for i, name in enumerate(('Attest', 'Attest + GET')):
        x = i * 580
        left, span = x+156, 311
        scale_x = span / ((high-low)*step)
        zero = left - low*step*scale_x
        out.append(text(x+26, 99, name, 22, weight=700))
        for j in range(low, high+1):
            xx = zero + j*step*scale_x
            out += [line(xx, 128, xx, 407, GUIDE if j else '#7f96a8'),
                    text(xx, 118, f'{j*step:g}%', 16, MUTED, 'middle')]
        for index, values in enumerate(changes):
            b = index % 2
            y = 153 + 98 * (index//2) + 35*b
            if not b:
                if index:
                    out.append(line(x+24, y-31, x+556, y-31))
                out.append(text(x+24, y+24, ('C8', 'C32', 'C64')[index//2], 19, weight=700))
            amount = values[i]
            end = zero + amount*scale_x
            out += [text(x+82, y+6, ('Rust', 'FFI')[b], 18, PALETTE[b], weight=700),
                    line(zero, y, end, y, PALETTE[b], 7), dot(end, y, b),
                    text(x+553, y+6, f'{amount:+.1f}%', 18, PALETTE[b], 'end', 700)]
    return '\n'.join(out + ['</g>', '</svg>']) + '\n'
