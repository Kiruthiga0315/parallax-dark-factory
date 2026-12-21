reset("d1")
for path in ("/exposures", "/summary"):
    as_of = call(f"{path}?as_of=-1", 422, error="validation_failed")
    known = call(f"{path}?as_of=0&known=1", 422, error="validation_failed")
    combined = call(f"{path}?as_of=-1&known=1", 422, error="validation_failed")
    assert combined == as_of, (path, as_of, known, combined)
    if as_of != known:
        print(f"PASS S4-031 {path}: published error messages distinguish as_of before known",
              flush=True)
    else:
        print(f"S4-031 {path}: precedence is not distinguishable in equal responses", flush=True)
