#!/bin/bash

echo "🚀 Starting IDS-ML Setup..."

# 1. Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv venv
fi

# 2. Activate environment and install requirements
echo "📥 Installing dependencies (this may take a minute)..."
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# 3. Success message
echo "✅ Setup complete!"
echo "✨ To run the dashboard, use:"
echo "   source venv/bin/activate && streamlit run app.py"
echo "--------------------------------------------------"

# 4. Ask to run the app immediately
read -p "Do you want to start the dashboard now? (y/n) " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]
then
    streamlit run app.py
fi
