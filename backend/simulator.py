import random


def random_event():
    events = [
        {"failed_logins": random.randint(0, 2)},  # normal
        {"failed_logins": random.randint(30, 80)},
        {"ports_touched": random.randint(150, 400)},
        {"requests_per_min": random.randint(1500, 4000)},
        {"mb_sent_out": random.randint(400, 900)},
        {"position_error_km": random.randint(8, 30), "asset": "atc_feed"},
    ]
    return random.choice(events)