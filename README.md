 # Access Log Analyzer
    #### Video Demo: https://youtu.be/S_eJp5HvB3c
    #### Description:
    This is my final project for the CS50P, I made a simple access log analyzer,
    as we know when we surf through website it shows us images, text, videos etc 
    which all are the resources that has been stored on a server, when we access
    that resources bowser sent request to access that resources which are stored
    on any server, in this process every server has a recored of that requests from
    which ip that has request which resource at which time, this data can be thousand
    and millions of line so to analyze that I built a python program which analyze 
    log data and flag IP's which have more than 40% bad request then flagged, why 40%
    becuase when I'm searching hoe can I flag IP's in log I get to know that there are
    some crawlers which use to gather information and they are official so to flag them
    I raise the minimum bar of bad requests to catch suspicios IP's and gives final 
    output in csv which further can be used for greater analysis.
