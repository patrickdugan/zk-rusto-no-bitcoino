"""Small, synthetic programs that exercise the HFC-01 compiler."""

from .framework import Builder, P, compile_program, execute, hecke_trace, output_values


def polynomial():
    builder = Builder()
    x = builder.input("x", "public")
    y = builder.input("y", "private")
    result = builder.add(builder.mul(y, y), x)
    builder.output("result", result)
    program = builder.program()
    shape = compile_program(program)
    assignments = [({"x": 3}, {"y": 7}), ({"x": 5}, {"y": 11}),
                   ({"x": P - 2}, {"y": P - 1})]
    instances = [execute(shape, public, private) for public, private in assignments]
    return program, assignments, instances


def conditional_accumulator():
    builder = Builder()
    state = builder.input("state", "public")
    delta = builder.input("delta", "public")
    enabled = builder.input("enabled", "private")
    updated = builder.add(state, builder.mul(delta, delta))
    builder.output("next", builder.select(enabled, updated, state))
    program = builder.program()
    shape = compile_program(program)
    state_value = 4
    assignments, instances = [], []
    for delta_value, bit in ((2, 1), (3, 0), (5, 1), (7, 1)):
        public, private = {"state": state_value, "delta": delta_value}, {"enabled": bit}
        instance = execute(shape, public, private)
        assignments.append((public, private))
        instances.append(instance)
        state_value = output_values(shape, instance)["next"]
    return program, assignments, instances


def hecke_spec():
    # HF-01 S_24 basis (Delta E4^3, Delta^2); T3 = 195660 I - 48 T2.
    t2 = [[696, 1], [20736000, 384]]
    t3 = [[((195660 if i == j else 0) - 48 * t2[i][j]) % P
           for j in range(2)] for i in range(2)]
    return {"operators": [t2, t3], "schedule": [0, 1, 0, 1, 0, 1],
            "b": [2, 7, P - 1, 0, 2, 7]}


def direct_trace(spec, initial0, initial1):
    """Independent integer matrix calculation, without the circuit DAG."""
    trace = [list(initial0), list(initial1)]
    for selected, coefficient in zip(spec["schedule"], spec["b"]):
        matrix = spec["operators"][selected]
        trace.append([(sum(a * b for a, b in zip(row, trace[-1]))
                       - coefficient * trace[-2][coordinate]) % P
                      for coordinate, row in enumerate(matrix)])
    return trace


def hecke_recurrence():
    spec = hecke_spec()
    dimension, steps = 2, len(spec["schedule"])
    builder = Builder()
    trace = [[builder.input(f"v{step}_{coordinate}", "public" if step < 2 else "private")
              for coordinate in range(dimension)] for step in range(steps + 2)]
    terminal = hecke_trace(builder, spec["operators"], spec["schedule"], spec["b"], trace)
    for coordinate, wire in enumerate(terminal):
        builder.output(f"terminal{coordinate}", wire)
    program = builder.program()
    shape = compile_program(program)
    assignments, instances = [], []
    for initial0, initial1 in (([1, 2], [3, 5]), ([11, 7], [13, 17])):
        values = direct_trace(spec, initial0, initial1)
        public = {f"v{step}_{coordinate}": value for step, row in enumerate(values[:2])
                  for coordinate, value in enumerate(row)}
        private = {f"v{step}_{coordinate}": value for step, row in enumerate(values)
                   if step >= 2 for coordinate, value in enumerate(row)}
        assignments.append((public, private))
        instances.append(execute(shape, public, private))
    return program, assignments, instances


EXAMPLES = {"polynomial": polynomial, "conditional_accumulator": conditional_accumulator,
            "hecke_recurrence": hecke_recurrence}
