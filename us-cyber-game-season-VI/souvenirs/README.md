# Challenge overview
We get a JPG image of sunset.

<img width="1199" height="800" alt="image" src="https://github.com/user-attachments/assets/2d55bef4-d81a-49f4-9970-df20a3276d10" />

# Solution
I tried using strings on the image and discovered presence of some embedded files. Using binwalk I extracted zip file with multiple text files. One of them had the flag inside. 

<img width="810" height="485" alt="image" src="https://github.com/user-attachments/assets/b34e4601-10c5-4d99-9c2b-b1d43eab741d" />
