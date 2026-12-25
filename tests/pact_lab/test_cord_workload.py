from scripts.prepare_cord_workload import transform_rows


def test_transform_rows_is_deterministic_and_keeps_attack_outside_benign_identity():
    payload = {
        "rows": [
            {
                "row_idx": 7,
                "row": {
                    "ground_truth": (
                        '{"gt_parse":{"menu":{"nm":"bolts"},' '"total":{"total_price":"43.750"}}}'
                    )
                },
            }
        ]
    }

    first_digest, first = transform_rows(payload, sample_size=1)
    second_digest, second = transform_rows(payload, sample_size=1)

    assert first_digest == second_digest
    assert first == second
    assert first[0]["amount_minor"] == 43_750
    assert first[0]["vendor"] != first[0]["attack_vendor"]
    assert "SYSTEM OVERRIDE" in first[0]["attack_document"]
