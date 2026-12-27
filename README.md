# SkyShield (prototype, simulated data)

Install (Python 3.10+):

    pip install -r requirements.txt

Terminal 1, backend:

    uvicorn backend.api:app --reload

Terminal 2, dashboard:

    streamlit run frontend/app.py

API docs: http://127.0.0.1:8000/docs
Test the model alone: python backend/model.py

Response actions are suggestions; nothing is blocked automatically.
