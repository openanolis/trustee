# SPDX-License-Identifier: Apache-2.0
"""Render compact, deterministic small multiples without a plotting dependency."""
from html import escape
from math import ceil, floor, log10

INK, MUTED, AXIS, GUIDE = '#181818', '#303030', '#545454', '#e6e6e6'
PALETTE = ('#006bb2', '#c64e00')
BACKENDS = ('Rust QVL', 'DCAP FFI')
PANEL_WIDTH = 352
PANELS = (
    ('throughput_ops_s', 'Throughput', 'ops/s'),
    ('p95_ms', 'P95 latency', 'ms'),
    ('process_cpu_pct', 'Process CPU', '%'),
    ('rss_max_mib', 'Sampled RSS', 'MiB'),
)


def text(x, y, value, size=18, color=INK, anchor='start', weight=400):
    return (f'<text x="{x:.1f}" y="{y:.1f}" fill="{color}" font-size="{size}" '
            f'font-weight="{weight}" text-anchor="{anchor}">{escape(str(value))}</text>')


def line(x1, y1, x2, y2, color=GUIDE, width=1.2):
    return (f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="{color}" stroke-width="{width}"/>')


def dot(x, y, i):
    style = f'fill="{PALETTE[i]}" stroke="white" stroke-width="0.9"'
    if not i:
        return f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.2" {style}/>'
    return f'<path d="M{x:.1f} {y-5.2:.1f}l5.2 5.2 -5.2 5.2 -5.2 -5.2Z" {style}/>'


def scale(peak):
    raw = peak * 1.045 / 4
    unit = 10 ** floor(log10(raw))
    step = next(x * unit for x in (1, 1.25, 1.5, 2, 2.5, 3, 4, 5, 6, 7.5, 8, 10)
                if x * unit >= raw)
    return step, ceil(peak * 1.045 / step)


def points(coords):
    return ' '.join(f'{x:.1f},{y:.1f}' for x, y in coords)


def figure(width, height, title, description):
    return [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" role="img">',
            f'<title>{escape(title)}</title>', f'<desc>{escape(description)}</desc>',
            f'<rect width="{width}" height="{height}" fill="white"/>',
            '<g font-family="Arial, Helvetica, sans-serif" font-variant="tabular-nums">',
            text(width / 2, 25, title, 21, anchor='middle')]


def trace(coords, backend, stride=1):
    dashed = ' stroke-dasharray="7 3"' if backend else ''
    out = [f'<polyline points="{points(coords)}" stroke="{PALETTE[backend]}" '
           f'stroke-linejoin="round" stroke-width="2.7" fill="none"{dashed}/>']
    out.extend(dot(x, y, backend) for x, y in coords[::stride])
    return out


def end_labels(x, ends, top, bottom):
    """Label the two traces directly, separating close endpoints vertically."""
    (y1, a), (y2, b) = sorted(ends)
    gap = 20
    mid = min(bottom - gap / 2, max(top + gap / 2, (y1 + y2) / 2))
    out = []
    for y, label_y, i in ((y1, min(y1, mid-gap/2), a), (y2, max(y2, mid+gap/2), b)):
        out += [line(x+5, y, x+14, label_y, PALETTE[i], 1.3),
                text(x+17, label_y+5, BACKENDS[i], 15, PALETTE[i])]
    return out


def panel(left, metric, name, unit, series, labels):
    # Concurrency levels are categorical, so 1 -> 8 and 8 -> 16 are equally spaced.
    x, top, bottom = left + 55, 73, 260
    xs = [x + 6 + j * 192 / (len(labels)-1) for j in range(len(labels))]
    peak = max(point[metric][2] for group in series for point in group)
    step, n = scale(peak)

    def ordinate(v):
        return bottom - (bottom - top) * v / (n * step)

    out = [text(left+PANEL_WIDTH/2, 55, f'{name} ({unit})', 18, weight=700, anchor='middle'),
           line(x, top, x, bottom, AXIS)]
    for i in range(n + 1):
        yy = ordinate(i * step)
        out += [line(x, yy, left+PANEL_WIDTH-16, yy, GUIDE if i else AXIS),
                line(x-4, yy, x, yy, AXIS),
                text(x-8, yy+5, f'{i*step:,g}', 15, MUTED, 'end')]
    for xx, label in zip(xs, labels):
        out += [line(xx, bottom, xx, bottom+5, AXIS),
                text(xx, bottom+21, label, 15, MUTED, 'middle')]
    out.append(text((xs[0]+xs[-1])/2, bottom+43, 'Concurrency', 16, anchor='middle'))

    # Draw the min-max ranges first so neither band covers the other median.
    for i, group in enumerate(series):
        upper = [(u, ordinate(p[metric][2])) for u, p in zip(xs, group)]
        lower = [(u, ordinate(p[metric][0])) for u, p in zip(xs, group)]
        out.append(f'<polygon fill="{PALETTE[i]}" fill-opacity=".12" '
                   f'points="{points(upper + lower[::-1])}"/>')
    ends = []
    for i, group in enumerate(series):
        path = [(u, ordinate(p[metric][1])) for u, p in zip(xs, group)]
        out.extend(trace(path, i))
        ends.append((path[-1][1], i))
    out.extend(end_labels(xs[-1], ends, top, bottom))
    return out


def chart(title, series, labels):
    out = figure(PANEL_WIDTH * len(PANELS), 315, title,
                 'Rust QVL (circles) and DCAP FFI (diamonds). Each point is the median of '
                 'three trials. Shading spans the minimum and maximum. Categories are equally spaced.')
    for j, spec in enumerate(PANELS):
        out.extend(panel(PANEL_WIDTH * j, *spec, series, labels))
    return '\n'.join(out + ['</g>', '</svg>']) + '\n'


def overview(rows):
    """Paired bars, linear zero baseline, exact values aligned at right."""
    out = figure(1160, 576, 'TDX | Throughput at 8 concurrent workers (ops/s)',
                 'Median of three trials. GET only reuses prior authorization, without quote verification.')
    left, right = 300, 868
    step, ticks = scale(max(max(rates) for _, rates in rows))
    for i in range(ticks + 1):
        x = left + (right-left) * i / ticks
        out += [text(x, 62, f'{step*i:,.0f}', 17, MUTED, 'middle'),
                line(x, 76, x, 566, GUIDE if i else AXIS)]
    for i, label in enumerate(BACKENDS):
        out.append(text(1005+130*i, 62, label, 18, PALETTE[i], 'end', 700))
    for j, (label, rates) in enumerate(rows):
        y = 104+j*62
        if j in (2, 4, 6):
            out.append(line(16, y-31, 1140, y-31))
        out.append(text(16, y+6, label, 19))
        for i, rate in enumerate(rates):
            width = (right-left) * rate / (step*ticks)
            out += [f'<rect x="{left}" y="{y-16+i*18}" width="{width:.2f}" height="14" '
                    f'fill="{PALETTE[i]}"/>',
                    text(1005+130*i, y+6, f'{rate:,.2f}', 19, PALETTE[i], 'end')]
    return '\n'.join(out + ['</g>', '</svg>']) + '\n'


def stability(series, duration):
    """Show deviations from each backend's own mean on a shared vertical scale."""
    traces = []
    for values in series:
        avg = sum(values) / len(values)
        traces.append([100 * (v / avg - 1) for v in values])
    limit = max(1, ceil(max(abs(v) for trace in traces for v in trace)))
    out = figure(1160, 344, 'REST AS | 8 concurrent workers | Rotating 32 quotes',
                 f'Per-second throughput relative to the mean of each backend over {duration} seconds.')
    out += [text(580, 56, 'Throughput deviation from the mean (%)', 18, anchor='middle', weight=700),
            line(75, 75, 75, 279, AXIS), line(75, 279, 1145, 279, AXIS)]

    def x(sec):
        return 75 + 976 * (sec-1) / (duration-1)

    for tick in (-1, -.5, 0, .5, 1):
        y = 177 - 102 * tick
        if tick != -1:
            out.append(line(75, y, 1145, y, GUIDE if tick else AXIS))
        out += [line(70, y, 75, y, AXIS), text(62, y+6, f'{tick*limit:g}', 17, MUTED, 'end')]
    for sec in [1, *range(10, duration, 10), duration]:
        out += [line(x(sec), 279, x(sec), 284, AXIS), text(x(sec), 302, sec, 17, MUTED, 'middle')]
    ends = []
    for i, values in enumerate(traces):
        coords = [(x(j+1), 177 - 102 * v / limit) for j, v in enumerate(values)]
        out.extend(trace(coords, i, stride=5))
        ends.append((coords[-1][1], i))
    out.extend(end_labels(x(duration), ends, 75, 279))
    out.append(text(563, 331, 'Elapsed time (s)', 18, anchor='middle'))
    return '\n'.join(out + ['</g>', '</svg>']) + '\n'


def deployment(changes):
    """Throughput differences with the built-in AS as the zero reference."""
    out = figure(1160, 405, 'KBS | Throughput change with local gRPC AS vs. built-in AS (%)',
                 'The baseline is the built-in AS at the same concurrency with the same backend.')
    lo = min(min(x) for x in changes)
    hi = max(max(x) for x in changes)
    step = max(10, 10 * ceil((max(0, hi) - min(0, lo))/40))
    low = min(-1, floor(lo / step))
    high = max(1, ceil(hi / step))
    for i, name in enumerate(('Attest', 'Attest + GET')):
        x = i * 580
        left, span = x+161, 306
        scale_x = span / ((high-low)*step)
        zero = left - low*step*scale_x
        out.append(text(x+290, 58, name, 19, weight=700, anchor='middle'))
        for j in range(low, high+1):
            xx = zero + j*step*scale_x
            out += [line(xx, 100, xx, 389, GUIDE if j else AXIS),
                    text(xx, 88, f'{j*step:g}', 17, MUTED, 'middle')]
        for index, values in enumerate(changes):
            b = index % 2
            y = 127 + 98 * (index//2) + 35*b
            if not b:
                if index:
                    out.append(line(x+16, y-31, x+560, y-31))
                out.append(text(x+16, y+24, ('C8', 'C32', 'C64')[index//2], 18))
            amount = values[i]
            end = zero + amount*scale_x
            out += [text(x+67, y+6, BACKENDS[b], 17, PALETTE[b]),
                    line(zero, y, end, y, PALETTE[b], 3.5), dot(end, y, b),
                    text(x+560, y+6, f'{amount:+.1f}%', 18, PALETTE[b], 'end')]
    return '\n'.join(out + ['</g>', '</svg>']) + '\n'
