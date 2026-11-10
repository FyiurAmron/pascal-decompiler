rm -rf "../build/$1"
python3 ../de.py ../corpus/"$@" -p "../build/$1"
